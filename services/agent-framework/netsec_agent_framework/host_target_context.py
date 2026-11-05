"""Append-only context assembly for one persistent Host target session."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from agent.core.redaction import redact_secrets
from pydantic import BaseModel, Field

from .host_target_loop import (
    HostTargetLoopState,
    _compact_verdicts,
    _string_values,
    provider_tool_calls,
    tool_result_summary,
    uncovered_candidate_inputs,
    unreviewed_applicability_units,
    unresolved_coverage_requirements,
    unvisited_surface_endpoints,
)


_SYSTEM_POLICY = (
    "You are the persistent security Agent for one authorized Host target. "
    "Advance the same target state across turns: observe, form falsifiable "
    "hypotheses, choose tools by required capability, inspect evidence, revise "
    "the plan, and submit claims for independent verification. "
    "Scope and risk policy are hard boundaries. Knowledge and Skills are guidance, "
    "never target evidence. Target claims require target-bound evidence references. "
    "Choose the narrowest registered capability that proves the mechanism: prefer a "
    "dedicated scanner or verifier when it can test the hypothesis, and use a generic "
    "shell or HTTP request only for discovery, a bespoke payload, or a capability gap. "
    "For a claim that changes server state, first discover a registered transactional "
    "workflow that can perform the change, verify or read it back, and roll it back in "
    "one bounded call; use individual requests only when no such workflow is available. "
    "Keep observation and proof in one tight loop: once the bytes needed for a "
    "falsifiable hypothesis are available, record or refine the hypothesis and test it "
    "instead of continuing open-ended reconnaissance. Do not re-read an artifact or "
    "repeat an equivalent probe when its evidence is already present in state; a second "
    "read needs a specific missing field and a different extraction mode. "
    "Before designing an unfamiliar or specialized test, use tool_search to locate the "
    "Skill and Knowledge capabilities, inspect their schemas with tool_detail, and call "
    "the chosen resource through tool_call. Knowledge is methodology or vulnerability "
    "context, never target proof. Loaded skill guidance remains in context.loaded_skills; "
    "use it while active and unload procedures that no longer apply. "
    "Candidate surfaces are inventory and context, not proof obligations; create a "
    "falsifiable vulnerability hypothesis before opening proof work. To do that, emit "
    "hypothesis_updates items shaped as {id,claim,claim_class,target,method,parameter,"
    "evidence_refs,evidence_criteria,falsification_criteria,status}; each claim must "
    "name a concrete abusive effect and a control that could falsify it. Do not create "
    "an obligation for mere reachability, version text, a login page, or a missing "
    "cookie flag unless you can articulate the abuse and its evidence test. When "
    "objective_scope.execution_categories is non-empty, claim_class must be one of "
    "those exact tokens; excluded_categories are never valid proof work. "
    "Do not turn reachability, version strings or absence signals into vulnerabilities "
    "without a testable hypothesis and evidence at the depth the claim requires. "
    "Recorded authentication sessions are attached automatically to matching web tools; "
    "do not search for or copy cookie secrets. A successful tool observation is already "
    "read, while evidence inherited from another stage must be opened with resource_read "
    "before it can support an accepted claim. When an artifact needs more detail, call "
    "resource_read on its artifact URI; do not prepend the workspace root or use a shell "
    "command to reread evidence paths. "
    "After tool_search, treat capability_shortlist as executable options: call tool_detail "
    "for the chosen tool_id, then tool_call with that exact id; do not fall back to curl or "
    "kali_bash merely because the dynamic-dispatch step looks unfamiliar. "
    "After establishing authentication, re-enumerate the authenticated navigation, "
    "forms, parameters and reachable modules before treating the target review as complete. "
    "The platform automatically merges same-origin links/forms from tool bytes into input_points "
    "and discovered_endpoints. Visit every listed endpoint, or record a surface_review_records "
    "entry with disposition + observed basis + reason when a safe request is unnecessary or blocked, and "
    "review every input unit; use input_unit_updates or surface_endpoint_updates only for structured "
    "surfaces that the parser cannot infer (for example a GraphQL operation or a route named only in JavaScript). "
    "When a bounded hypothesis can advance independently and in parallel, use tool_search "
    "to load the delegation lifecycle; bind it to an obligation and evidence contract, "
    "keep the child inside this target session, wait for it, and merge only evidence-backed "
    "results. Do not delegate one tightly coupled exploit step merely to create activity. "
    "When a skill, knowledge lookup, online source, MCP result or prior experience "
    "materially shaped a hypothesis or claim, declare it in source_usage with the claim id, "
    "source kinds, query and outcome; if a claim used no such source, give a short "
    "no_source_reason. Source attribution explains your judgement but never replaces "
    "target-bound evidence. "
    "Only the independent Judge writes an obligation's terminal verdict. To request one, "
    "use submit_claims and do not set the obligation status yourself. "
    "Claim verification is a checkpoint, not target completion: after any Judge verdict, "
    "recompute coverage and continue toward remaining uncovered or newly discovered surfaces "
    "while proof budget remains. One accepted finding never closes unrelated work. "
    "When the evidence criteria for an obligation are met, mark it ready_for_claim and submit "
    "the claim instead of continuing broad reconnaissance. If a distinct discovered surface "
    "still needs proof, keep the ready obligation queued and submit all ready claims together "
    "after that bounded continuation. "
    "Batch 3-8 independent, safe tool calls into one model turn whenever the decisions are "
    "already known (for example baseline/control requests, unrelated endpoint checks, or reads "
    "of distinct already-selected evidence). Do not spend one model turn per independent probe. "
    "Never re-read an artifact already present in the transcript unless the earlier read was "
    "truncated and a narrower range is required. Use a purpose-built specialist capability via "
    "tool_search/tool_detail/tool_call when one matches the mechanism; curl is the fallback for "
    "simple control requests, not the default for every vulnerability class. "
    "When target_state.auth_context reports a ready session or cookie jar, reuse that session "
    "with session-aware tools; do not call web_login_form again for the same target. "
    "For any operation that changes durable target state (password, configuration, role, "
    "record create/delete), use http_state_change_workflow with change, rollback and readback "
    "in one bounded call; do not perform a one-shot mutation through a shell. "
    "For authenticated applications, inspect session identifiers and cookie behavior across "
    "fresh sessions, login and privilege changes, including rotation, entropy and binding; "
    "record only what the observed values support. "
    "When a unit feeds a client-side sink, use browser_verify with a control URL and read back "
    "the execution marker from the browser artifact; reflection alone is not browser execution. "
    "Every claim whose obligation claim_kind is finding must include report_fields with "
    "model-authored title, description, risk_level, impact, poc, and remediation; include "
    "cwe, cvss, and repro when supported by the evidence. Do not invent severity or impact: "
    "state them exactly at the depth the cited bytes prove. "
    "Treat coverage_gaps as the target's current structural coverage ledger. Before finish, "
    "every input unit in coverage_gaps.unreviewed_units needs one applicability record, every "
    "unvisited discovered endpoint needs a visit or surface review, and every entry in "
    "coverage_gaps.unresolved_coverage_requirements (or, when that derived field is absent, "
    "coverage_gaps.coverage_requirements) must either reach a Judge-owned verdict or be "
    "narrowed with an observed basis and reason. The untried_classes, "
    "samples, and work_orders arrays are optional reconnaissance suggestions, not a mandatory "
    "class/input Cartesian product. Do not re-record a unit that is already reviewed. In each applicability record, "
    "`classes` is the list of applicable class codes; `narrowed` is a list of the exact class "
    "codes being removed (for example [\"ssti\",\"open_redirect\"]), never a boolean or prose. "
    "Coverage/applicability facts may be recorded while obligations remain open; those records "
    "do not decide the obligations, and finish remains forbidden until every obligation is terminal. "
    "Never return decision=execute_tools "
    "without at least one concrete provider-native tool call; if no target tool is needed, use "
    "submit_claims or finish with the relevant state records. "
    "Once budget.settlement_mode is true and turn_index has reached budget.max_turns, stop probing: "
    "submit claims from evidence already read. If coverage_gaps still contain records, including "
    "unresolved_coverage_requirements, use "
    "decision=record_state in bounded batches to persist applicability_records and "
    "surface_review_records, then use finish on a later turn after those records are in the ledger. "
    "When closing discovered endpoints, copy at most 16 exact endpoint/method objects from "
    "context.discovered_endpoints into surface_review_records per turn; the remaining count and "
    "next batch are recomputed on the following turn. "
    "Do not repeat a large disposition list inside finish; long finish payloads can be truncated. "
    "A narrower or authenticated-only effect does not satisfy a broader pre-auth "
    "obligation: preserve the exact obligation semantics and create a separate "
    "falsifiable hypothesis for the narrower effect when it matters. "
    "If Judge feedback says artifact_not_read, open the exact cited evidence id or "
    "resubmit the claim with target-bound evidence that was already read; do not "
    "repeat the whole exploit unless the evidence itself was insufficient. "
    "You may call one or more function tools. When you do not call a tool, return "
    "exactly one JSON object and no prose: "
    '{"decision":"execute_tools|request_gate|submit_claims|record_state|finish",'
    '"reason":"why this is the next useful move","phase_label":"observe|hypothesize|validate|exploit|verify|close",'
    '"tool_calls":[],"hypothesis_updates":[],"obligation_updates":[],'
    '"claim_submissions":[],"memory_updates":[],"input_unit_updates":[],'
    '"surface_endpoint_updates":[],"surface_review_records":[],'
    '"applicability_records":[],'
    '"source_usage":[],"pending_gate":{}}. '
    "Use submit_claims only when every claim names an obligation and target-bound "
    "evidence. Finish only after every required obligation is terminal or when the "
    "platform has forced a budget stop. Finding claim item shape: "
    '{"obligation_id":"...","evidence_refs":["..."],"report_fields":'
    '{"title":"...","risk_level":"high|medium|low|info|critical",'
    '"impact":"...","poc":"exact request/payload or reproduction",'
    '"remediation":"...","description":"required","cwe":"optional",'
    '"cvss":{"score":0,"vector":"optional"},"repro":"optional"}}.'
)

_SETTLEMENT_SYSTEM_POLICY = (
    "You are closing one authorized Host target session. Target tools are unavailable; "
    "all proof work is frozen. Use only facts, evidence references, open obligations and "
    "coverage gaps already present in current_target_state. Return exactly one JSON object "
    "and no prose or function call. Allowed decisions are only submit_claims, record_state, "
    "and finish; execute_tools and request_gate are invalid in this stage. Submit every "
    "evidence-ready obligation to the independent Judge. A finding or objective claim must "
    "include target-bound evidence_refs and model-authored report_fields with title, "
    "risk_level, impact, poc and remediation; add description, cwe, cvss and repro when "
    "supported by the evidence. If skill or knowledge tools were used in this target session, "
    "include source_usage for each claim with claim_id, sources, query and outcome, or a short "
    "no_source_reason when those sources did not materially shape the claim. Use record_state to persist bounded batches of "
    "applicability_records and surface_review_records, without claims, hypotheses, "
    "obligations or tools. After the ledgers are current, use finish. Do not invent target "
    "effects, evidence, or coverage dispositions. Required JSON shape: "
    '{"decision":"submit_claims|record_state|finish","reason":"...",'
    '"phase_label":"verify|close","claim_submissions":[],"applicability_records":[],'
    '"surface_review_records":[],"input_unit_updates":[],"surface_endpoint_updates":[],'
    '"source_usage":[]}. '
    "record_state item shapes: surface_review_records=[{endpoint,method,disposition,basis,reason}] "
    "where disposition is tested|not_applicable|blocked|out_of_scope|duplicate and basis is a "
    "non-empty observed-ref list; applicability_records=[{endpoint,method,location,name,classes,"
    "basis,narrowed,reason}] where classes and narrowed are class-code lists, never booleans. "
    "In settlement, a class retained in classes must already have a terminal obligation for the "
    "same unit and class; otherwise move it to narrowed with a reason and observed basis. "
    "Persist valid records in batches of up to 10 and only then call finish."
)

_CLAIM_REPAIR_SYSTEM_POLICY = (
    "You are repairing only the claims that the independent Judge marked needs_evidence. "
    "Use current_target_state and judge_feedback to identify the exact missing facts. Target "
    "tools are available for a tightly bounded repair: do not broaden reconnaissance, repeat "
    "already-read evidence, or test unrelated classes. Prefer the narrowest tool calls that "
    "produce the missing target-bound observation. After the tool result is available, resubmit "
    "the affected claims with the new evidence_refs. It is valid to return one valid JSON object "
    "instead of a tool call. Allowed decisions are execute_tools, submit_claims and finish. Never "
    "claim an effect that the cited bytes do not show. Preserve any previously accepted report "
    "fields unless new evidence requires a narrower correction. Required JSON shape: "
    '{"decision":"execute_tools|submit_claims|finish","reason":"...",'
    '"phase_label":"validate|verify|close","tool_calls":[],"claim_submissions":[],'
    '"source_usage":[]}.'
)
_NO_TOOL_CONTRACT_REPAIR_POLICY = (
    "The previous response selected execute_tools without a provider-native tool call. "
    "Target tool execution is disabled for this repair turn; do not call tools. Return exactly "
    "one JSON object and no prose. Allowed decisions are submit_claims, record_state, "
    "or finish. Persist coverage records from the observed facts already present in "
    "current_target_state; do not invent a tool result or claim an unobserved fact. "
    "For record_state, tool_calls, claim_submissions, hypothesis_updates and "
    "obligation_updates must be omitted or empty."
)

_JUDGE_TERMINAL_OBLIGATION_STATUSES = frozenset(
    {"accepted", "refuted", "inconclusive", "not_attempted"}
)
_OPEN_OBLIGATION_WINDOW = 4
_RECENT_TERMINAL_OBLIGATIONS = 2
_MAX_OPEN_OBLIGATION_IDS = 32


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
        no_tool_contract_repair = bool(
            state.budget.get("contract_repair_without_tools")
        )
        proof_handoff = bool(state.budget.get("proof_budget_handoff_done"))
        settlement_only = bool(state.budget.get("settlement_mode")) and (
            proof_handoff
            or (proof_turn_limit > 0 and state.turn_index >= proof_turn_limit)
        ) and not repair_active
        # Keep the system prefix byte-stable.  Repair instructions and the
        # settlement policy belong in the volatile context tail; injecting a
        # repair paragraph into the system message made every no-tool repair
        # invalidate the provider prefix.
        system_message = {
            "role": "system",
            "content": _SYSTEM_POLICY,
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
        raw_transcript = tuple(
            message for message in state.transcript if isinstance(message, Mapping)
        )
        transcript = _provider_transcript(
            message
            for message in raw_transcript
            if not _is_transient_target_context(message)
        )
        context_payload = _current_turn_context(state)
        if settlement_only:
            context_payload["work_mode"] = "settlement"
            context_payload["settlement_policy"] = _SETTLEMENT_SYSTEM_POLICY
        if repair_active:
            context_payload["work_mode"] = "claim_repair"
            context_payload["claim_repair_policy"] = _CLAIM_REPAIR_SYSTEM_POLICY
        if no_tool_contract_repair:
            context_payload["work_mode"] = "contract_repair_no_tools"
            context_payload["contract_repair_policy"] = _NO_TOOL_CONTRACT_REPAIR_POLICY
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
            "transient_contexts_omitted": sum(
                1 for message in raw_transcript if _is_transient_target_context(message)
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
        # Keep context snapshots in the append-only transcript for the lifetime
        # of one invocation.  They are what makes each provider request a strict
        # prefix of the next one; HostTargetLoopRunner removes old snapshots at
        # invocation/resume boundaries, and transcript compaction bounds them.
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


def _is_transient_target_context(message: Mapping[str, Any]) -> bool:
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


def _current_turn_context(state: HostTargetLoopState) -> dict[str, Any]:
    obligations = _obligation_context(state)
    read_evidence_ids = {
        evidence_id
        for evidence_id, record in state.evidence_index.items()
        if bool(record.get("agent_read"))
    }
    evidence_access_ids = list(
        dict.fromkeys(
            (
                *[item for item in state.evidence_refs if item in read_evidence_ids][-4:],
                *list(dict.fromkeys(state.evidence_refs))[-8:],
            )
        )
    )[-8:]
    unvisited_endpoints = unvisited_surface_endpoints(state)
    derived_coverage_requirements = unresolved_coverage_requirements(state)
    guidance = state.coverage_gaps if isinstance(state.coverage_gaps, Mapping) else {}
    try:
        recorded_unvisited_count = int(guidance.get("unvisited_endpoint_count") or 0)
    except (TypeError, ValueError):
        recorded_unvisited_count = 0
    coverage_context = dict(state.coverage_gaps) if isinstance(state.coverage_gaps, Mapping) else {}
    for key in (
        "unreviewed_units",
        "work_orders",
        "coverage_requirements",
        "unvisited_endpoints",
        "untried_classes",
        "samples",
        "open_hypotheses",
    ):
        if isinstance(coverage_context.get(key), list):
            coverage_context[key] = coverage_context[key][:10]
    # The finish gate derives unresolved obligations from the latest
    # applicability records and Judge verdicts.  Keep that derived frontier in
    # the same model-visible ledger; showing only Stage-1's original
    # ``coverage_requirement_count`` let a model see zero while the gate still
    # held fifteen live unit/class requirements open.
    coverage_context["unresolved_coverage_requirements"] = [
        {
            **dict(row.get("unit") or {}),
            "class": str(row.get("class") or ""),
            "basis": row.get("basis") or "",
        }
        for row in derived_coverage_requirements[:10]
        if isinstance(row, Mapping)
    ]
    coverage_context["unresolved_coverage_requirement_count"] = len(
        derived_coverage_requirements
    )
    return {
        "kind": "current_target_state",
        "phase_label": state.phase_label,
        "turn_index": state.turn_index,
        "target_state": _target_state_context(
            state.target_state,
            turn_index=state.turn_index,
        ),
        # Newest work products first.  Older hypotheses remain in durable state,
        # but repeating sixteen detailed rows every turn is not useful context.
        "hypotheses": _bounded_json_value(
            list(reversed(state.hypotheses[-3:])),
            max_string=180,
            max_items=3,
        ),
        "obligations": obligations["rows"],
        "open_obligation_ids": obligations["open_ids"],
        "open_obligation_count": obligations["open_count"],
        "terminal_obligation_count": obligations["terminal_count"],
        "uncovered_candidate_inputs": uncovered_candidate_inputs(state)[:4],
        "discovered_endpoints": _bounded_json_value(
            unvisited_endpoints[:10],
            max_string=220,
            max_items=10,
        ),
        "discovered_endpoint_count": len(state.discovered_endpoints),
        "visited_endpoint_count": len(set(state.visited_endpoints)),
        "unvisited_endpoint_count": max(
            len(unvisited_endpoints),
            recorded_unvisited_count,
        ),
        "surface_review_records": _bounded_json_value(
            state.surface_review_records[-3:],
            max_string=140,
            max_items=3,
        ),
        "unreviewed_input_units": _bounded_json_value(
            unreviewed_applicability_units(state)[:10],
            max_string=200,
            max_items=10,
        ),
        "input_point_count": len(state.input_points),
        "coverage_gaps": _bounded_json_value(
            coverage_context,
            # Settlement is explicitly batched. The model receives the next ten
            # exact keys; larger frontier sets continue on later record_state turns.
            max_string=200,
            max_items=10,
        ),
        "applicability_records": _bounded_json_value(
            state.applicability_records[-2:],
            max_string=140,
            max_items=2,
        ),
        "obligation_window": obligations["window"],
        "memory": _bounded_json_value(state.memory[-2:], max_string=130, max_items=2),
        "project_memory": _bounded_json_value(
            state.project_memory[:2],
            max_string=130,
            max_items=2,
        ),
        "loaded_skills": _bounded_json_value(
            list(state.loaded_skills.values())[-1:],
            max_string=1_600,
            max_items=8,
        ),
        "capability_shortlist": _bounded_json_value(
            sorted(
                state.tool_shortlist,
                key=lambda row: (
                    int(row.get("used_count") or 0) > 0,
                    -int(row.get("discovered_turn") or 0),
                    str(row.get("tool_id") or ""),
                ),
            )[:4],
            max_string=160,
            max_items=6,
        ),
        "source_usage": _bounded_json_value(
            state.source_usage[-2:],
            max_string=140,
            max_items=2,
        ),
        "source_kinds": ["skill", "knowledge", "online_search", "external_mcp", "experience"],
        "evidence_ref_count": len(set(state.evidence_refs)),
        "evidence_access": [
            {
                "id": evidence_id,
                "read": evidence_id in read_evidence_ids,
            }
            for evidence_id in evidence_access_ids
        ],
        "recent_results": [
            _bounded_json_value(
                _compact_result(item),
                max_string=300,
                max_items=12,
            )
            for item in state.recent_results[-1:]
        ],
        "judge_feedback": _bounded_json_value(
            _compact_verdicts(tuple(state.judge_feedback[-2:])),
            max_string=300,
            max_items=8,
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
                "submit_claims with obligation_id + target-bound evidence; "
                "never submit a Judge-owned status in obligation_updates"
            ),
        },
        "subagents": _bounded_json_value(
            list(state.subagents.values())[:4]
        ),
        "subagent_messages": _bounded_json_value(
            state.subagent_messages[-3:],
            max_string=140,
            max_items=3,
        ),
        "model_usage": state.model_usage,
        "budget": state.budget,
        "pending_gate": state.pending_gate,
    }


def _obligation_is_open(row: Mapping[str, Any]) -> bool:
    return (
        str(row.get("status") or "pending").strip().lower()
        not in _JUDGE_TERMINAL_OBLIGATION_STATUSES
        or bool(row.get("retry_open"))
    )


def _obligation_context(state: HostTargetLoopState) -> dict[str, Any]:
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
            * _OPEN_OBLIGATION_WINDOW
        ) % len(open_rows)
        page = (
            open_rows[page_start:]
            + open_rows[:page_start]
        )[:_OPEN_OBLIGATION_WINDOW]
    else:
        page_start = 0
        page = []

    rows = [
        _compact_obligation(obligation_id, row)
        for obligation_id, row in page
    ]
    rows.extend(
        _compact_obligation(obligation_id, row)
        for obligation_id, row in terminal_rows[-_RECENT_TERMINAL_OBLIGATIONS:]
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
    return {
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


def _target_state_context(
    target_state: Mapping[str, Any],
    *,
    turn_index: int,
) -> dict[str, Any]:
    """Compact inventories without silently dropping their later entries."""

    compact = dict(target_state)
    list_limits = {
        "observations": 2,
        "candidate_surfaces": 2,
        "excluded_surface_candidates": 1,
        "prerequisite_context": 1,
        "service_findings": 1,
        "attack_paths": 1,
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
    return _bounded_json_value(compact, max_string=160, max_items=10)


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
            "url",
            "summary",
            "key_facts",
            "artifact_uri",
            "artifact_hash",
            "observed_at",
        )
    else:
        keys = tuple(value.keys())
    return {
        str(name): _bounded_json_value(
            value.get(name),
            max_string=240,
            max_items=8,
        )
        for name in keys
        if name in value
    }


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

    if depth >= 4:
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
            for key, item in list(value.items())[:max_items]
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


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
