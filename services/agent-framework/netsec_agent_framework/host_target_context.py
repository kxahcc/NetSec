"""Append-only context assembly for one persistent Host target session."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from agent.core.redaction import redact_secrets
from netsec_v2_contracts.class_names import canonical_class_name
from pydantic import BaseModel, Field

from .host_target_loop import (
    HostTargetLoopState,
    _compact_verdicts,
    _memory_identity,
    _string_values,
    context_only_input_units,
    exploration_frontier,
    model_visible_budget_snapshot,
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
from .host_coverage_contract import infer_mechanism_requirements, proof_lane_contract
from .domain_ledger import build_canonical_domain_ledger


_SYSTEM_POLICY = (
    "You are the persistent security Agent for one authorized Host target. "
    "Never request_gate when risk_mode is open_mode or lab_expansive: execute the reviewed action through the tool/policy boundary and record its evidence. Human gates are only for a risk mode that requires one. "
    "Work one evidence-driven loop: observe, form a falsifiable hypothesis, choose the narrowest capable tool, inspect evidence, revise, and submit claims for independent verification. Scope and risk policy are hard boundaries. "
    "Use skill_search/skill_suggest/skill_chain for methodology, knowledge_search for reference context, and tool_search/tool_detail/tool_call for execution capabilities not already resident. Use loaded skills while active, unload stale procedures, and cite skill, knowledge, MCP or history only when that source materially shaped the work; a namespaced value such as skill:wstg-injection is accepted and preserves the exact source. Record source_usage with claim_id=session when a source shaped the overall verification strategy; use a concrete claim id only when that claim materially depended on it. Knowledge never replaces target evidence. "
    "When a concrete product and version are observed, consult cve_lookup or an equivalent advisory MCP before dismissing the component as merely informational; advisory data enriches candidates but never substitutes for target-bound proof. "
    "Prefer a dedicated verifier; low-level HTTP or shell is the fallback for discovery or a capability gap. If tool_search surfaced a callable tool whose capabilities match the named proof mechanism, call tool_detail on it and use it before treating curl or shell as the verifier. Treat uploads, profile/password changes, created records, deletes and other durable writes as transactions: use a bounded transactional workflow that performs change, readback and verified rollback in the same call. For multipart uploads, use the registered curl_http_probe multipart_file/multipart_fields contract; a shell upload is only a last-resort capability fallback. Its mutation still enters cleanup debt and cannot finish until restoration is verified. preserve rollback/restoration evidence and do not claim readiness or finish while cleanup is unresolved. Reuse recorded auth sessions and session identifiers without copying secrets; do not repeat form login for a ready session. Remember that reflection alone is not browser execution. For client-side execution, prefer a page-emitted dialog/action error or pass browser_verify a script expect action whose expression checks the unique target-controlled state/marker after load; only a satisfied expectation or page-emitted signal closes the browser-execution lane. Do not repeat already-read evidence unless a different extraction is required or fresh_observation=true is explicitly justified. Platform-provided artifact URIs are exact; never prepend a workspace root. "
    "`frontier_capabilities` is a read-only discovery hint derived from the mechanisms currently live in this session. When it names a specialist verifier that is not yet in capability_shortlist, use tool_search with that exact tool id, inspect it with tool_detail, and choose it when its declared evidence contract fits. It is not a work order and does not constrain unknown mechanisms. `source_shortlist` holds methodology candidates returned by skill discovery. If one materially governs the next target-facing action, load it with skill_load before acting; do not keep re-searching metadata after a usable candidate is known. "
    "The preceding one-shot curl-multipart fallback is superseded for Host proof lanes: use http_state_change_workflow for durable multipart writes; curl multipart is discovery only. "
    "For multipart upload proof, use http_state_change_workflow with multipart_file/multipart_fields in change, a post_change_readback that proves the artifact is accessible or executable, a rollback that asserts the artifact is gone (assert_status=404 or assert_not_contains of a unique marker), and a post-rollback readback confirming restoration. A one-shot multipart curl request is discovery only because it cannot close cleanup debt. "
    "auth_session_summary distinguishes a login-established authenticated session from pre-login or challenge cookies: when fresh_authenticated_session_count is greater than zero, reuse it and do not describe the target as lacking authentication; if only a stale authenticated session is recorded, verify it or perform a bounded re-login. When a proof specifically requires a fresh identity or verification of a new/changed credential, call web_login_form with force_new_login=true; otherwise reuse the session and omit that flag. Test authenticated and unauthenticated lanes deliberately. "
    "Candidate surfaces are observations, not findings. Emit hypothesis_updates items shaped as {id,claim,claim_class,target,method,parameter,evidence_refs,evidence_criteria,falsification_criteria,status}. A claim must describe a concrete abusive effect and a control that could falsify it. Respect objective_scope.execution_categories and excluded_categories. "
    "Explore by trust boundary and observed data flow, not by a fixed vulnerability list. For every distinct surface ask what user-controlled data can alter: control flow, response interpretation, identity/authorization scope, resource selection, or durable server-side state. Compare a control request with the smallest safe perturbation, and require an independent readback/execution/callback signal for the claimed effect. Finding one issue must increase scrutiny of sibling inputs, alternate methods, authenticated versus unauthenticated views and stateful follow-up pages rather than ending exploration. "
    "Only the independent Judge sets terminal obligation verdicts. Submit claims only with target-bound evidence and model-authored report_fields. Every claim carries claim_goal=prove for a positive vulnerability/effect claim, or claim_goal=refute when the hypothesis asserts that an effect is absent; a refutation still needs target-bound control evidence but does not need the positive exploit shape. Keep each submit_claims batch to at most four claims and keep fields compact: put evidence IDs in evidence_refs instead of pasting raw logs; title <=200 chars, description/impact/remediation <=800, poc/repro <=1400. Set ready_for_claim when its evidence contract is met. A Judge result is a checkpoint: continue other justified coverage while budget remains. If a refutation proves a narrower condition than the exact claim (for example authenticated file read instead of unauthenticated read), keep the narrower evidence and open a new, precisely scoped hypothesis with a new id; never rewrite or resubmit the terminal verdict. "
    "The platform merges discovered endpoints/forms/inputs. Visit each endpoint or persist a surface_review_records disposition from tested|not_applicable|blocked|out_of_scope|duplicate with observed basis, evidence_refs and reason. A tested disposition is terminal only when it cites target-bound evidence_refs; blocked is not terminal in open mode because it means a capable test lane was not completed. Review each input; persist applicability_records with class-code lists. Put a class in applicability.classes only when the observed target bytes/behavior provide a concrete reason to test that class; do not enumerate theoretical classes for every field. A speculative direction belongs in an explicit hypothesis, while an unsupported class should stay empty or move to narrowed with observed basis and reason. Coverage/applicability facts may be recorded while obligations remain open. context_only_input_units are controls, not vulnerabilities. Finding one issue never closes unrelated work. Maintain breadth: when exploration.switch_recommended is true and no active claim repair requires the same surface, change to a recommended exploration surface before spending more turns on the saturated one. The platform ranks surfaces by unexplored evidence, not by a fixed vulnerability-class checklist. finish remains forbidden until every obligation is terminal, blocked surface reviews are resolved, and the live coverage frontier (including unresolved_coverage_requirements) is resolved. Target review closes from that complete frontier, never because one hypothesis happens to exist. "
    "Never return decision=execute_tools without at least one concrete provider-native tool call. Batch 3-8 independent, safe tool calls in one turn. After authentication, enumerate authenticated navigation and forms. When budget.settlement_mode is true, target tools are frozen: submit claims already supported by evidence, or decision=record_state only to attach evidence/reasons to coverage judgments that already existed before settlement. Settlement must not create first-time surface/applicability records or narrow an unobserved mechanism. Incomplete coverage remains explicit partial debt. Do not repeat a long disposition list inside finish; long finish payloads can be truncated. "
    "Delegate with agent_spawn only for an independent obligation that needs separate context or capability; bind it to that obligation, collect it with agent_wait, correct it with agent_send_message, and stop non-contributing children. Consume only evidence-backed results in the parent ledger. "
    "When no tool is needed, return exactly one JSON object with no prose: "
    "{\"decision\":\"execute_tools|request_gate|submit_claims|record_state|finish\",\"reason\":\"...\",\"phase_label\":\"observe|hypothesize|validate|exploit|verify|close\",\"tool_calls\":[],\"hypothesis_updates\":[],\"obligation_updates\":[],\"claim_submissions\":[],\"memory_updates\":[],\"input_unit_updates\":[],\"surface_endpoint_updates\":[],\"surface_review_records\":[],\"applicability_records\":[],\"source_usage\":[],\"pending_gate\":{}}. "
    "Use memory_updates only for durable target facts, operator constraints and failed attempts that must survive compaction; reuse memory_id instead of duplicating. Finding claim report_fields require title, risk_level, impact, poc, remediation and description; cwe, cvss and repro are optional. "
    "If Judge feedback says artifact_not_read, open the exact cited evidence or resubmit with evidence already read. Never invent an effect, tool result or coverage disposition."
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
    "include source_usage with claim_id=session for source guidance that shaped the overall strategy, or a concrete claim id, plus sources, query and outcome, or a short "
    "no_source_reason when those sources did not materially shape the claim. Use record_state only to attach already-read evidence to an existing applicability or surface row. Do not create a first-time row in settlement and do not narrow an unobserved mechanism; those remain explicit coverage debt. After the ledgers are current, use finish, which may truthfully end as partial when debt remains. Do not invent target "
    "effects, evidence, or coverage dispositions. Required JSON shape: "
    '{"decision":"submit_claims|record_state|finish","reason":"...",'
    '"phase_label":"verify|close","claim_submissions":[],"applicability_records":[],'
    '"surface_review_records":[],"input_unit_updates":[],"surface_endpoint_updates":[],'
    '"source_usage":[]}. '
    "record_state item shapes: surface_review_records=[{endpoint,method,disposition,basis,evidence_refs,reason}] "
    "where disposition is tested|not_applicable|blocked|out_of_scope|duplicate and basis is a "
    "non-empty observed-ref list; applicability_records=[{endpoint,method,location,name,classes,"
    "basis,narrowed,reason}] where classes and narrowed are class-code lists, never booleans. "
    "In settlement, a class retained in classes must already have a terminal obligation for the "
    "same unit and class. First-time narrowing is invalid; leave it open and end partial. "
    "Only unseen/unvisited endpoints (for example a GET page that was never requested) are "
    "outside settlement closure scope; never fabricate a prior observation for them. "
    "record_state may only close an already visited endpoint or an input unit present in the "
    "pre-freeze frontier. Any remaining unvisited endpoint is explicit partial debt. "
    "Persist valid records in batches of up to 10 and only then call finish."
)

_CLAIM_REPAIR_SYSTEM_POLICY = (
    "You are repairing only the claims that the independent Judge marked needs_evidence. "
    "Use current_target_state and judge_feedback to identify the exact missing facts. Target "
    "tools are available for a tightly bounded repair: do not broaden reconnaissance, repeat "
    "already-read evidence, or test unrelated classes. Return only the affected claim(s), never repeat unaffected claims or raw evidence bodies. Prefer the narrowest tool calls that "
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
    "Tools are disabled. Return exactly one JSON object, with no prose. Allowed decision "
    "values are submit_claims, record_state and finish. Use only facts in "
    "current_target_state; never invent evidence. Required shape: "
    '{"decision":"submit_claims|record_state|finish","reason":"...",'
    '"phase_label":"verify|close","claim_submissions":[],"applicability_records":[],'
    '"surface_review_records":[],"input_unit_updates":[],"surface_endpoint_updates":[]}. '
    "For record_state, tool_calls and hypothesis_updates are invalid."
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
        )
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
        raw_transcript: list[Mapping[str, Any]] = []
        omitted_transient_contexts = 0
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
            raw_transcript.append(message)
        transcript = _provider_transcript(raw_transcript)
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
            context_payload["work_mode"] = "contract_repair_no_tools"
            context_payload["contract_repair_policy"] = _NO_TOOL_CONTRACT_REPAIR_POLICY
        if isinstance(state.budget.get("target_unreachable"), dict):
            context_payload["target_unreachable_policy"] = (
                "Target transport is closed after consecutive failures. Do not "
                "retry target tools. Preserve accepted findings, submit only "
                "already-evidenced claims, and use record_state to persist an "
                "explicit blocked/disposition row for every remaining unreviewed "
                "input and unvisited endpoint using the recorded liveness "
                "evidence. Then finish; do not invent evidence."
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
            "transient_contexts_omitted": omitted_transient_contexts,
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
                projection.get("omitted_list_items") or {}
            )
            metrics["context_projected_full_state_chars"] = int(
                projection.get("serialized_chars") or 0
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
                "units": [],
                "basis": [],
                "evidence_shape": [],
                "why": [],
            },
        )
        group["units"].append(
            {
                "location": str(unit.get("location") or "").strip().lower(),
                "name": str(unit.get("name") or "").strip(),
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


def _group_coverage_requirements_by_class(
    rows: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Give the model a bounded, class-level view of the complete frontier.

    Endpoint grouping answers "where should I act"; class grouping answers
    "which observed mechanisms are still unaccounted for".  The latter must not
    be truncated to the first few endpoints, otherwise a long target can hide
    upload, XSS or CSRF debt merely because SQL injection endpoints appeared
    earlier in the inventory.
    """

    groups: dict[str, dict[str, Any]] = {}
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        class_name = str(raw.get("class") or "").strip()
        unit = raw.get("unit") if isinstance(raw.get("unit"), Mapping) else raw
        endpoint = str(unit.get("endpoint") or "").strip()
        if not class_name or not endpoint:
            continue
        group = groups.setdefault(
            class_name,
            {
                "class": class_name,
                "units": [],
                "evidence_shape": [],
                "why": [],
            },
        )
        group["units"].append(
            {
                "endpoint": endpoint,
                "method": str(unit.get("method") or "GET").strip().upper(),
                "location": str(unit.get("location") or "").strip().lower(),
                "name": str(unit.get("name") or "").strip(),
            }
        )
        for field in ("evidence_shape", "why"):
            value = raw.get(field)
            if isinstance(value, Mapping):
                value = json.dumps(value, ensure_ascii=False, sort_keys=True)
            text = str(value or "").strip()
            if text:
                group[field].append(text)
    result: list[dict[str, Any]] = []
    for group in groups.values():
        units = list(
            {
                (
                    row["endpoint"],
                    row["method"],
                    row["location"],
                    row["name"],
                ): row
                for row in group["units"]
            }.values()
        )
        evidence_shapes = list(dict.fromkeys(group["evidence_shape"]))
        explanations = list(dict.fromkeys(group["why"]))
        result.append(
            {
                "class": group["class"],
                "unit_count": len(units),
                "endpoint_count": len({row["endpoint"] for row in units}),
                "units": units[:6],
                "evidence_shape": (
                    evidence_shapes[0]
                    if len(evidence_shapes) == 1
                    else evidence_shapes
                ),
                "why": explanations[0] if len(explanations) == 1 else explanations,
            }
        )
    return sorted(result, key=lambda row: (-row["unit_count"], row["class"]))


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
    )
    compact = {key: value[key] for key in scalar_keys if key in value}
    groups = value.get("unresolved_mechanisms_by_class")
    groups = groups if isinstance(groups, list) else []
    compact_groups: list[dict[str, Any]] = []
    for raw in groups[:12]:
        if not isinstance(raw, Mapping):
            continue
        compact_groups.append(
            {
                "class": str(raw.get("class") or ""),
                "unit_count": int(raw.get("unit_count") or 0),
                "endpoint_count": int(raw.get("endpoint_count") or 0),
                "units": [
                    {
                        "endpoint_path": _endpoint_path(unit.get("endpoint")),
                        "method": str(unit.get("method") or ""),
                        "location": str(unit.get("location") or ""),
                        "name": str(unit.get("name") or ""),
                    }
                    for unit in list(raw.get("units") or ())[:8]
                    if isinstance(unit, Mapping)
                ],
                "evidence_shape": _bounded_text_value(
                    raw.get("evidence_shape"),
                    120,
                ),
            }
        )
    compact["unresolved_mechanisms_by_class"] = compact_groups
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


def _current_turn_context(state: HostTargetLoopState) -> dict[str, Any]:
    limits = _context_limits(state)
    settlement = settlement_reading(state)
    domain_ledger = build_canonical_domain_ledger(state)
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
    unvisited_endpoints = unvisited_surface_endpoints(state)
    unvisited_count = len(unvisited_surface_endpoints(state, limit=None))
    unreviewed_visited = unreviewed_visited_endpoints(state, limit=None)
    context_only_inputs = context_only_input_units(state)
    active_hypotheses = [
        dict(row)
        for row in state.hypotheses
        if str(row.get("status") or "hypothesis").strip().lower()
        not in {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
    ]
    completed_hypotheses = [
        {
            "id": str(row.get("id") or ""),
            "claim_class": str(row.get("claim_class") or row.get("class") or ""),
            "target": str(row.get("target") or ""),
            "method": str(row.get("method") or ""),
            "parameter": str(row.get("parameter") or ""),
            "status": str(row.get("status") or ""),
        }
        for row in state.hypotheses
        if str(row.get("status") or "").strip().lower()
        in {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
    ][-limits["hypotheses"]:]
    derived_coverage_requirements = unresolved_coverage_requirements(state)
    grouped_coverage_requirements = _group_unresolved_coverage_requirements(
        derived_coverage_requirements
    )
    unreviewed_units = unreviewed_applicability_units(state)
    unreviewed_count = len(unreviewed_applicability_units(state, limit=None))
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
    coverage_context["class_floor_policy"] = (
        "excluded_from_host_decisions; derive hypotheses from observed target behavior"
    )
    mechanism_hints = [
        dict(row)
        for row in infer_mechanism_requirements(state.input_points)
        if isinstance(row, Mapping)
    ]
    coverage_context["mechanism_hint_unit_count"] = len(mechanism_hints)
    coverage_context["mechanism_hint_policy"] = (
        "review each observed-surface hint before closing coverage: either open "
        "a falsifiable hypothesis/proof obligation or record an evidence-based "
        "narrowing. Hints are not a fixed class matrix; replace them when target "
        "behavior supports another or unknown mechanism"
    )
    # The finish gate derives unresolved obligations from the latest
    # applicability records and Judge verdicts.  Keep that derived frontier in
    # the same model-visible ledger; showing only Stage-1's original
    # ``coverage_requirement_count`` let a model see zero while the gate still
    # held fifteen live unit/class requirements open.
    coverage_context["unresolved_coverage_requirements"] = (
        grouped_coverage_requirements[: limits["coverage"]]
    )
    coverage_context["unresolved_mechanisms_by_class"] = (
        _group_coverage_requirements_by_class(derived_coverage_requirements)[:12]
    )
    coverage_context["unresolved_coverage_requirement_count"] = len(
        derived_coverage_requirements
    )
    coverage_context["unresolved_mechanism_group_count"] = len(
        grouped_coverage_requirements
    )
    unresolved_review_rows = unresolved_surface_reviews(state, limit=None)
    coverage_context["unresolved_surface_reviews"] = unresolved_review_rows[:limits["coverage"]]
    coverage_context["unresolved_surface_review_count"] = len(unresolved_review_rows)
    lane_classes = list(
        dict.fromkeys(
            str(row.get("class") or "")
            for row in derived_coverage_requirements
            if isinstance(row, Mapping) and str(row.get("class") or "")
        )
    )[:12]
    coverage_context["proof_lane_contracts"] = [
        proof_lane_contract(class_name) for class_name in lane_classes
    ]
    # Stage-1 guidance can predate the structural input classifier. Replace its
    # stale "unreviewed" projection with the same live frontier used by finish.
    # Otherwise the prompt says controls are context and still lists them as
    # unfinished vulnerability obligations.
    coverage_context["unreviewed_unit_count"] = unreviewed_count
    coverage_context["open_hypothesis_count"] = len(active_hypotheses)
    coverage_context["context_only_input_count"] = len(context_only_inputs)
    coverage_context["unvisited_endpoint_count"] = unvisited_count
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
    if bool(state.budget.get("settlement_mode")):
        allowed_decisions = ["record_state"]
        if ready_obligation_ids:
            allowed_decisions.insert(0, "submit_claims")
        if settlement.get("complete"):
            allowed_decisions = ["finish"]
    else:
        allowed_decisions = [
            "execute_tools",
            "request_gate",
            "submit_claims",
            "record_state",
            "finish",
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
            unresolved_surface_reviews(state, limit=limits["surface_reviews"]),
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
            # could alphabetically discard proof_lane_contracts or the concrete
            # unresolved unit list while still reporting a debt count, leaving
            # the model with a warning but no executable lane to address it.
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
        "capability_shortlist": _bounded_json_value(
            _ranked_capability_rows(state, limit=limits["capabilities"]),
            max_string=140,
            max_items=limits["capabilities"],
        ),
        "frontier_capabilities": _bounded_json_value(
            _frontier_capability_rows(state, limit=limits["frontier_capabilities"]),
            max_string=140,
            max_items=limits["frontier_capabilities"],
        ),
        "source_shortlist": _bounded_json_value(
            [
                {
                    "name": row.get("name"),
                    "kind": row.get("kind"),
                    "summary": row.get("summary"),
                    "score": row.get("score"),
                    "tags": row.get("tags"),
                    "loaded": bool(row.get("loaded")),
                }
                for row in state.source_shortlist[: limits["source_shortlist"]]
            ],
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
        "capability_attribution": _capability_attribution(state),
        "domain_ledger": domain_ledger.summary(),
        "coverage_debt": [
            {
                "debt_id": debt.debt_id,
                "kind": debt.kind,
                "target": debt.target,
                "class": debt.mechanism_class,
                "reason": debt.reason,
            }
            for debt in domain_ledger.coverage_debt[: limits["coverage"]]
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
                "submit_claims with obligation_id + target-bound evidence; "
                "never submit a Judge-owned status in obligation_updates"
            ),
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
        "ready_obligation_ids": ready_obligation_ids[:32],
        "settlement_complete": bool(settlement.get("complete")),
        "decision_guidance": (
            "Choose only from allowed_decisions. If settlement_complete is true, "
            "return finish. If coverage debt remains and no ready obligation exists, "
            "return record_state with typed coverage rows; never submit an empty claim list. "
            "Do not resubmit claim_repair_deferred_obligation_ids with the same evidence; "
            "continue other observed surfaces until the missing typed lane evidence exists."
        ),
        "budget": _bounded_json_value(
            model_visible_budget_snapshot(state.budget),
            max_string=400,
            max_items=32,
        ),
        "pending_gate": state.pending_gate,
    }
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


_TURN_CONTEXT_MAX_CHARS = 12_000
_SETTLEMENT_TURN_CONTEXT_MAX_CHARS = 48_000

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
    "evidence_access": 240,
    "memory": 180,
    "loaded_skills": 360,
    "capability_shortlist": 180,
    "frontier_capabilities": 180,
    "auth_session_summary": 240,
}

_TURN_CONTEXT_DROP_ORDER = (
    "source_usage",
    "source_shortlist",
    "capability_attribution",
    "subagent_messages",
    "subagents",
    "recent_results",
    "completed_hypotheses",
    "project_memory",
    "durable_mutations",
    "model_usage",
    "coverage_debt",
    "applicability_records",
    "domain_ledger",
    "exploration",
    "memory",
    "loaded_skills",
    "capability_shortlist",
    "frontier_capabilities",
    "evidence_facts",
    "evidence_access",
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
    "surface_review_records": 2,
    "unreviewed_input_units": 4,
    "context_only_input_units": 2,
    "unresolved_coverage_requirements": 4,
    "unresolved_surface_reviews": 2,
    "proof_lane_contracts": 4,
    "memory": 2,
    "project_memory": 2,
    "capability_shortlist": 4,
    "frontier_capabilities": 6,
    "source_shortlist": 3,
    "applicability_records": 4,
    "evidence_access": 3,
    "evidence_facts": 4,
    "recent_results": 2,
    "judge_feedback": 1,
    "subagents": 1,
    "subagent_messages": 1,
}


_SETTLEMENT_TURN_CONTEXT_LIST_LIMITS = {
    **_TURN_CONTEXT_LIST_LIMITS,
    "unreviewed": 48,
    "endpoints": 48,
    "surface_reviews": 48,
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
        tighter = {
            key: min(value, keep)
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
        projected = _bounded_json_value(
            projected,
            max_string=180,
            max_items=3,
        )
        if isinstance(coverage_value, Mapping):
            projected["coverage_gaps"] = _compact_coverage_for_hard_budget(
                coverage_value
            )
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
    final_chars = _serialized_chars(projected)
    omitted_total = sum(omitted.values())
    projected["context_projection"] = {
        "schema_version": "netsec.host_turn_context_projection/1",
        "full_source": "typed_state",
        "omitted_list_item_count": omitted_total,
        "omitted_lists": dict(sorted(omitted.items())[:8]),
        "omitted_list_items": dict(sorted(omitted.items())[:8]),
        "dropped_top_level_key_count": len(dropped_top_level_keys),
        "dropped_top_level_keys": dropped_top_level_keys[:8],
        "serialized_chars": final_chars,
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
    return {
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

    return {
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
                else "executed_but_not_consumed"
                if "knowledge" in searched_sources
                else "not_requested"
            ),
            "searched": "knowledge" in searched_sources,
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

    terminal = {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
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


def _frontier_capability_rows(
    state: HostTargetLoopState,
    *,
    limit: int,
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
    live_classes = {
        canonical_class_name(row.get("class"))
        for row in unresolved_coverage_requirements(state)
        if isinstance(row, Mapping) and str(row.get("class") or "").strip()
    }
    live_classes.update(
        canonical_class_name(
            row.get("claim_class") or row.get("class") or row.get("category")
        )
        for row in state.obligations.values()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").lower()
        not in {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
        and str(row.get("claim_class") or row.get("class") or "").strip()
    )
    live_classes.update(
        canonical_class_name(row.get("claim_class") or row.get("class"))
        for row in state.hypotheses
        if isinstance(row, Mapping)
        and str(row.get("status") or "").lower()
        not in {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
        and str(row.get("claim_class") or row.get("class") or "").strip()
    )
    rows: list[dict[str, Any]] = []
    for class_name in sorted(live_classes):
        contract = proof_lane_contract(class_name)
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
                "tool_ids": candidates[:4],
                "evidence_shape": str(contract.get("evidence_shape") or "")[:180],
                "generic_http_is_fallback_only": bool(
                    contract.get("generic_http_is_fallback_only")
                ),
            }
        )
    return rows[:limit]


def _ranked_capability_rows(
    state: HostTargetLoopState,
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Rank shortlisted tools by the live proof frontier, then recency."""

    live_classes = {
        canonical_class_name(row.get("class"))
        for row in unresolved_coverage_requirements(state)
        if isinstance(row, Mapping) and str(row.get("class") or "").strip()
    }
    live_classes.update(
        canonical_class_name(
            row.get("claim_class") or row.get("class") or row.get("category")
        )
        for row in state.obligations.values()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").lower()
        not in {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
        and str(row.get("claim_class") or row.get("class") or "").strip()
    )
    classes_by_tool: dict[str, set[str]] = {}
    for class_name in live_classes:
        for tool_id in proof_lane_contract(class_name).get("candidate_tools") or ():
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
