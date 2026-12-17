"""Authoritative state helpers for the persistent Host target session."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl, urlparse

from netsec_legacy_v2_runtime.host_target_loop import (
    HostTargetLoopState,
    ensure_hypothesis_obligations,
    host_tool_reuse_key,
    model_visible_budget_snapshot,
    settlement_reading,
    tool_result_summary,
)
from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger
from netsec_agent_framework.host_domain_contract import (
    CompletionPolicy,
    derive_target_graph,
)
from agent.core.redaction import redact_secrets
from netsec_v2_contracts import ContractViolation

from netsec_control_plane.class_vocabulary import OBSERVATION_CATEGORIES, class_alias
from netsec_control_plane.objective_scope import ObjectiveScope
from netsec_control_plane.agent_task_contract import host_target_task_id
from .host_report_snapshot import (
    build_host_report_snapshot,
    compact_host_report_projection,
)


HOST_TARGET_LOOP_EVENT_TYPES = {
    "initialize": "host.session.started",
    "agent_turn": "host.agent_turn.completed",
    "tool_actions": "host.tool_batch.completed",
    "human_gate": "host.gate.requested",
    "verify_claims": "host.evidence.judged",
    "finish": "host.session.finished",
    "cancelled": "host.session.cancelled",
    "budget_exhausted": "host.session.finished",
    "contract_repair_exhausted": "host.session.finished",
    "gate_resolved": "host.gate.resolved",
}

_HOST_TARGET_EVENT_TYPE_SET = frozenset(HOST_TARGET_LOOP_EVENT_TYPES.values())


def _normalize_handoff_surface_target(value: Any, fallback: str) -> str:
    """Resolve a Stage-1 host/path lead against the approved target origin."""

    text = str(value or "").strip()
    fallback = str(fallback or "").strip()
    if not text:
        return fallback
    parsed = urlparse(text)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return text
    fallback_parsed = urlparse(fallback)
    if fallback_parsed.scheme not in {"http", "https"} or not fallback_parsed.netloc:
        return text
    scheme = fallback_parsed.scheme.casefold()
    origin = f"{scheme}://{fallback_parsed.netloc}"
    if text.startswith("//"):
        candidate = urlparse(f"{scheme}:{text}")
        return (
            f"{scheme}:{text}"
            if str(candidate.hostname or "").casefold()
            == str(fallback_parsed.hostname or "").casefold()
            else ""
        )
    if text.startswith("/"):
        return origin + text
    candidate = urlparse(f"//{text}")
    if not candidate.hostname or candidate.hostname.casefold() != str(
        fallback_parsed.hostname or ""
    ).casefold():
        # A scheme-less host from another origin is not silently promoted into
        # this approved Host session. Stage-1 may retain it as context, but it
        # must not create a target obligation or endpoint debt here.
        return ""
    return f"{scheme}://{text}"


def build_initial_host_target_state(
    host_run: Any,
    *,
    task: Any,
) -> HostTargetLoopState:
    """Build one target-level state from the durable Host handoff."""

    handoff = host_run.handoff
    target = handoff.target
    target_value = str(target.url or target.host or target.ip or "")
    obligations: dict[str, dict[str, Any]] = {}
    prerequisite_context: list[dict[str, Any]] = []
    candidate_surfaces: list[dict[str, Any]] = []
    excluded_surface_candidates: list[dict[str, Any]] = []
    objective_scope = ObjectiveScope.parse(
        handoff.scope_snapshot.objectives
    )
    task_payload = task if isinstance(task, Mapping) else {}
    task_metadata = task_payload.get("metadata")
    if not isinstance(task_metadata, Mapping):
        task_metadata = getattr(task, "metadata", {})
    if not isinstance(task_metadata, Mapping):
        task_metadata = {}
    requested_depth = str(
        task_metadata.get("requested_intensity")
        or task_metadata.get("requested_depth")
        or "validation"
    ).strip().lower()
    completion_policy = None
    raw_completion_policy = task_metadata.get("completion_policy")
    if isinstance(raw_completion_policy, Mapping):
        try:
            completion_policy = CompletionPolicy.model_validate(
                dict(raw_completion_policy)
            )
        except ValueError:
            completion_policy = None
    if completion_policy is None:
        completion_policy = CompletionPolicy.default_for(
            risk_mode=str(getattr(handoff.risk_mode, "value", handoff.risk_mode)),
            requested_depth=requested_depth,
        )
    scoped_objective = bool(
        objective_scope.explicit
        or objective_scope.excluded_categories
    )

    def collect_surface(
        row: dict[str, Any],
        claim_class: str,
    ) -> None:
        if (
            scoped_objective
            and claim_class.lower()
            in {
                item.lower()
                for item in objective_scope.prerequisite_categories
            }
        ):
            prerequisite_context.append(dict(row))
        if (
            scoped_objective
            and not objective_scope.allows_execution(claim_class)
        ):
            excluded_surface_candidates.append(dict(row))
        else:
            candidate_surfaces.append(dict(row))

    for hypothesis in handoff.asm_hypotheses:
        claim_class = class_alias(hypothesis.claim_code)
        surface_target = _normalize_handoff_surface_target(
            hypothesis.target_binding,
            target_value,
        )
        if not surface_target:
            continue
        surface_row = {
            "surface_id": hypothesis.hypothesis_id,
            "claim_class": claim_class,
            "claim": hypothesis.claim,
            "target": surface_target,
            "parameter": str(
                getattr(hypothesis, "parameter", "")
                or getattr(hypothesis, "param", "")
                or ""
            ).strip(),
            "method": str(
                getattr(hypothesis, "method", "") or "GET"
            ).strip().upper(),
            "why": list(hypothesis.why),
            "evidence_refs": [
                ref.evidence_id for ref in hypothesis.evidence_refs
            ],
            "source": "asm_hypothesis",
        }
        # An ASM entry is a candidate surface / lead.  The Host Agent must turn
        # it into a falsifiable proposition before it becomes a proof
        # obligation; otherwise cookie flags, reachability and version strings
        # become mandatory "exploits" and crowd out real vulnerability work.
        collect_surface(surface_row, claim_class)
    for candidate in handoff.hypotheses:
        claim_class = class_alias(candidate.category)
        surface_target = _normalize_handoff_surface_target(
            candidate.url,
            target_value,
        )
        if not surface_target:
            continue
        row = {
            "surface_id": candidate.finding_id,
            "claim_class": claim_class,
            "claim_kind": candidate.channel_type or "candidate",
            "claim": candidate.title,
            "target": surface_target,
            "parameter": candidate.param,
            "method": str(candidate.method or "GET").strip().upper(),
            "evidence_refs": [
                ref.evidence_id for ref in candidate.evidence_refs
            ],
            "source": "candidate_finding",
        }
        collect_surface(row, claim_class)

    # ASM hypotheses and candidate findings often describe the same target
    # surface. Keeping both made the Host context count one input point twice and
    # gave the model duplicate work. Merge on semantic identity while retaining
    # the union of evidence and the richer candidate-finding metadata.
    deduped_surfaces: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for row in candidate_surfaces:
        key = (
            str(row.get("claim_class") or "").strip().lower(),
            str(row.get("target") or "").strip().rstrip("/").lower(),
            str(row.get("method") or "").strip().upper(),
            str(row.get("parameter") or "").strip().lower(),
        )
        existing = deduped_surfaces.get(key)
        if existing is None:
            deduped_surfaces[key] = dict(row)
            continue
        merged = dict(existing)
        merged["evidence_refs"] = list(
            dict.fromkeys(
                [
                    *list(existing.get("evidence_refs") or ()),
                    *list(row.get("evidence_refs") or ()),
                ]
            )
        )
        if (
            str(row.get("source") or "") == "candidate_finding"
            and str(existing.get("source") or "") != "candidate_finding"
        ):
            merged.update(row)
            merged["evidence_refs"] = list(
                dict.fromkeys(
                    [
                        *list(row.get("evidence_refs") or ()),
                        *list(existing.get("evidence_refs") or ()),
                    ]
                )
            )
        deduped_surfaces[key] = merged
    candidate_surfaces = list(deduped_surfaces.values())

    initial_input_points: list[dict[str, Any]] = []
    initial_discovered_endpoints: list[dict[str, Any]] = []
    for row in candidate_surfaces:
        raw_target = str(row.get("target") or "").strip()
        if not raw_target.startswith(("http://", "https://")):
            continue
        method = str(row.get("method") or "GET").strip().upper()
        endpoint = raw_target.split("?", 1)[0].split("#", 1)[0]
        query_names = {
            str(name).strip()
            for name, _value in parse_qsl(
                raw_target.split("?", 1)[1] if "?" in raw_target else "",
                keep_blank_values=True,
            )
            if str(name).strip()
        }
        initial_discovered_endpoints.append(
            {
                "endpoint": endpoint,
                "method": method,
                "source_ref": str(row.get("surface_id") or ""),
                "tool_id": "stage1_handoff",
            }
        )
        params = [
            item.strip()
            for item in str(row.get("parameter") or "").split(",")
            if item.strip()
        ]
        for name in params:
            explicit_location = str(row.get("location") or "").strip().lower()
            if explicit_location:
                location = explicit_location
            elif method == "GET" and name in query_names:
                location = "query"
            else:
                # A Stage-1 lead can name a POST parameter without carrying the
                # observed form semantics that determine query/form/multipart/JSON.
                # Host must discover that location from target bytes instead of
                # manufacturing an authoritative input surface here.
                continue
            initial_input_points.append(
                {
                    "endpoint": endpoint,
                    "method": method,
                    "location": location,
                    "name": name,
                    "declared_type": str(row.get("declared_type") or ""),
                    "is_token": bool(row.get("is_token")),
                    "sample": str(row.get("sample") or ""),
                    "source_ref": str(row.get("surface_id") or ""),
                    "tool_id": "stage1_handoff",
                    "source_kind": "stage1_candidate_observation",
                }
            )

    initial_input_points = list(
        {
            (
                str(row.get("endpoint") or "").casefold(),
                str(row.get("method") or "GET").upper(),
                str(row.get("location") or "").casefold(),
                str(row.get("name") or "").casefold(),
            ): row
            for row in initial_input_points
        }.values()
    )
    initial_discovered_endpoints = list(
        {
            (
                str(row.get("endpoint") or "").casefold(),
                str(row.get("method") or "GET").upper(),
            ): row
            for row in initial_discovered_endpoints
        }.values()
    )

    if objective_scope.explicit:
        existing_classes = {
            str(row.get("claim_class") or "").strip().lower()
            for row in obligations.values()
        }
        for required_class in sorted(
            objective_scope.completion_categories or ()
        ):
            if required_class.lower() in existing_classes:
                continue
            obligation_id = stable_host_obligation_id(
                "objective",
                required_class,
            )
            obligations[obligation_id] = {
                "id": obligation_id,
                "claim_class": required_class,
                "claim_kind": "objective",
                "claim": (
                    f"Validate the operator-required "
                    f"{required_class} objective."
                ),
                "target": target_value,
                "status": "pending",
                "evidence_criteria": [
                    f"target-bound evidence supports an accepted {required_class} conclusion",
                ],
                "falsification_criteria": [
                    f"bounded target tests refute the {required_class} hypothesis",
                ],
                "evidence_refs": [],
            }
    elif not obligations:
        obligation_id = stable_host_obligation_id(
            "objective",
            "target_review",
        )
        obligations[obligation_id] = {
            "id": obligation_id,
            "claim_class": "target_review",
            "claim_kind": "coverage",
            "claim": (
                "Review the target context and candidate surfaces, then "
                "either establish falsifiable vulnerability hypotheses or "
                "record an evidence-backed conclusion that no testable "
                "surface was found."
            ),
            "target": target_value,
            "status": "pending",
            "required_depth": "l1_observed",
            "evidence_criteria": [
                "target-bound observations review the supplied candidate surfaces",
                "a new falsifiable hypothesis is recorded when a surface can be abused",
            ],
            "falsification_criteria": [
                "no candidate surface is reachable or testable within scope",
            ],
            "evidence_refs": [
                ref.evidence_id for ref in handoff.evidence_refs
            ],
        }

    evidence_targets: dict[str, set[str]] = {}
    for surface in candidate_surfaces:
        surface_target = _normalize_handoff_surface_target(
            surface.get("target"),
            target_value,
        )
        if not surface_target:
            continue
        for evidence_id in surface.get("evidence_refs") or ():
            evidence_id = str(evidence_id or "").strip()
            if evidence_id:
                evidence_targets.setdefault(evidence_id, set()).add(surface_target)
    for finding in handoff.service_findings:
        if not isinstance(finding, Mapping):
            continue
        finding_target = _normalize_handoff_surface_target(
            finding.get("url") or finding.get("endpoint"),
            target_value,
        )
        raw_ids = finding.get("evidence_ids") or finding.get("evidence_refs") or ()
        if isinstance(raw_ids, str):
            raw_ids = raw_ids.split()
        for evidence_id in raw_ids:
            evidence_id = str(evidence_id or "").strip()
            if evidence_id and finding_target:
                evidence_targets.setdefault(evidence_id, set()).add(finding_target)

    evidence_refs: dict[str, dict[str, Any]] = {}
    for ref in (*handoff.evidence_refs, *handoff.chain_evidence_refs):
        if not ref.evidence_id:
            continue
        record = {
            "evidence_id": ref.evidence_id,
            "artifact_uri": ref.artifact_uri,
            "artifact_hash": ref.artifact_hash,
            "observed_at": ref.observed_at.isoformat() if ref.observed_at else "",
        }
        targets = evidence_targets.get(ref.evidence_id, set())
        if len(targets) == 1:
            record["target_binding"] = {"url": next(iter(targets))}
        evidence_refs[ref.evidence_id] = record
    risk_mode = str(getattr(handoff.risk_mode, "value", handoff.risk_mode))
    target_state = {
        "asset_id": target.asset_id,
        "host": target.host,
        "ip": target.ip,
        "url": target.url,
        "port": target.port,
        "service": target.service,
        "service_findings": [dict(item) for item in handoff.service_findings],
        "attack_paths": [
            item.model_dump(mode="json")
            for item in handoff.attack_paths
        ],
        "prerequisite_context": prerequisite_context,
        # Persist the complete handoff inventory.  The prompt assembler
        # pages it deterministically per turn, so later input points are
        # not lost merely because the first prompt has a bounded window.
        "candidate_surfaces": candidate_surfaces,
        "excluded_surface_candidates": excluded_surface_candidates,
    }
    benchmark_adapter = getattr(
        handoff.scope_snapshot,
        "benchmark_adapter",
        None,
    )
    adapter_payload = (
        benchmark_adapter.model_dump(mode="json")
        if hasattr(benchmark_adapter, "model_dump")
        else dict(benchmark_adapter)
        if isinstance(benchmark_adapter, Mapping)
        else {}
    )
    objective_contract: dict[str, Any] = {}
    if bool(getattr(handoff.scope_snapshot, "benchmark_mode", False)) and adapter_payload:
        adapter_target = str(adapter_payload.get("target") or target_value).strip()
        declared_channels = list(handoff.scope_snapshot.proof_channels)
        adapter_proof_channel = str(
            adapter_payload.get("proof_channel")
            or (declared_channels[0] if len(declared_channels) == 1 else "")
        ).strip()
        objective_contract = {
            "schema_version": "netsec.host_objective_contract/1",
            "adapter_id": str(adapter_payload.get("adapter_id") or ""),
            "effect_kind": "",
            "claim_classes": [],
            "target": adapter_target,
            "accepted_target_prefixes": [adapter_target.rstrip("/") + "/"],
            "method": "",
            "required_evidence_kinds": [],
            "success_assertions": list(
                adapter_payload.get("success_assertions")
                or (adapter_payload.get("objective"),)
            ),
            "proof_channel": adapter_proof_channel,
            "proof_payload_contract": dict(
                adapter_payload.get("proof_payload_contract") or {}
            ),
            "proof_payload_mode": str(
                adapter_payload.get("proof_payload_mode") or "required_keys"
            ),
            "oracle_url": str(adapter_payload.get("oracle_url") or "").strip(),
            "oracle_method": str(
                adapter_payload.get("oracle_method") or "GET"
            ).strip().upper(),
            "oracle_response_contract": dict(
                adapter_payload.get("oracle_response_contract") or {}
            ),
            "accepted_claim_kinds": ["finding", "observation", "objective"],
            "cleanup_requirements": list(
                adapter_payload.get("cleanup_requirements") or ()
            ),
            "created_turn": 0,
            "updated_turn": 0,
        }
    return HostTargetLoopState(
        engagement_id=str(host_run.engagement_id),
        mission_id=str(host_run.mission_id or ""),
        host_run_id=str(host_run.run_id),
        target=target_value,
        scope_snapshot_id=str(handoff.scope_snapshot.snapshot_id),
        risk_mode=risk_mode,
        completion_policy=completion_policy,
        target_graph=derive_target_graph(
            target=target_value,
            discovered_endpoints=initial_discovered_endpoints,
            visited_endpoints=(),
            input_points=initial_input_points,
            target_state=target_state,
        ),
        objective_scope={
            "objective": str(handoff.scope_snapshot.objectives or ""),
            "proof_channels": list(handoff.scope_snapshot.proof_channels),
            "benchmark_mode": bool(
                getattr(handoff.scope_snapshot, "benchmark_mode", False)
            ),
            "benchmark_adapter": adapter_payload,
            "approved_asset_ids": list(handoff.approved_asset_ids),
            **objective_scope.to_payload(),
            "non_claim_classes": sorted(
                {
                    *OBSERVATION_CATEGORIES,
                    "candidate",
                    "coverage",
                    "target_review",
                }
            ),
        },
        objective_contract=objective_contract,
        target_state=target_state,
        hypotheses=[],
        obligations=obligations,
        evidence_refs=list(evidence_refs),
        evidence_index=evidence_refs,
        input_points=initial_input_points,
        discovered_endpoints=initial_discovered_endpoints,
        project_memory=[
            {"kind": "handoff_service_finding", **dict(item)}
            for item in handoff.service_findings[:24]
        ],
        budget={
            "max_tool_calls": 256,
            "max_turns": 32,
            "scope": "host_target_session",
            "preflight_strict": True,
        },
    )


def stable_host_obligation_id(kind: str, source_id: str) -> str:
    value = str(source_id or "").strip()
    if not value:
        raise ContractViolation("Host target obligation source id must not be empty")
    return f"obligation:{kind}:{value}"


def latest_host_target_state(
    events: Iterable[Any],
    *,
    engagement_id: str,
    run_id: str,
) -> HostTargetLoopState | None:
    for event in reversed(tuple(events)):
        if str(_field(event, "engagement_id")) != engagement_id:
            continue
        if str(_field(event, "event_type")) not in _HOST_TARGET_EVENT_TYPE_SET:
            continue
        payload = _field(event, "payload")
        payload = payload if isinstance(payload, Mapping) else {}
        event_run_id = str(
            _field(event, "run_id")
            or payload.get("host_run_id")
            or ""
        )
        if event_run_id != run_id:
            continue
        raw_state = payload.get("state")
        if not isinstance(raw_state, Mapping):
            # Runtime projection events publish the typed state as compact
            # top-level fields rather than a nested ``state`` document.  The
            # previous reader skipped every such event, so the Host mission
            # endpoint could not see the target workboard at all.
            raw_obligations = payload.get("obligations")
            if isinstance(raw_obligations, (list, tuple)):
                obligations = {
                    str(row.get("id") or row.get("obligation_id") or ""): dict(row)
                    for row in raw_obligations
                    if isinstance(row, Mapping)
                    and str(row.get("id") or row.get("obligation_id") or "").strip()
                }
            elif isinstance(raw_obligations, Mapping):
                obligations = {
                    str(key): dict(row)
                    for key, row in raw_obligations.items()
                    if isinstance(row, Mapping)
                }
            else:
                obligations = {}
            raw_state = {
                "engagement_id": payload.get("engagement_id") or engagement_id,
                "mission_id": payload.get("mission_id") or "",
                "host_run_id": payload.get("host_run_id") or run_id,
                "target": payload.get("target") or "",
                "phase_label": payload.get("phase_label") or "observe",
                "turn_index": int(payload.get("turn_index") or 0),
                "terminal_status": payload.get("terminal_status") or "",
                "hypotheses": list(payload.get("hypotheses") or ()),
                "obligations": obligations,
                "evidence_refs": list(payload.get("evidence_refs") or ()),
                "recent_results": list(payload.get("recent_results") or ()),
                "context_metrics": list(payload.get("context_metrics") or ()),
                "model_usage": dict(payload.get("model_usage") or {}),
                "budget": dict(payload.get("budget") or {}),
            }
        try:
            state = HostTargetLoopState.model_validate(dict(raw_state))
        except ValueError:
            continue
        if state.host_run_id == run_id and state.engagement_id == engagement_id:
            ensure_hypothesis_obligations(state)
            return state
    return None


def canonical_evidence_records(
    events: Iterable[Any],
    evidence_ids: Iterable[str],
) -> dict[str, dict[str, Any]]:
    """Find canonical records for accepted child evidence in the event ledger."""

    requested = [str(item).strip() for item in evidence_ids if str(item).strip()]
    if not requested:
        return {}
    aliases: dict[str, str] = {}
    for evidence_id in requested:
        variants = {evidence_id}
        if evidence_id.startswith("ev_tool_"):
            variants.add(evidence_id[len("ev_tool_"):])
        else:
            variants.add(f"ev_tool_{evidence_id}")
        for variant in variants:
            aliases[variant] = evidence_id
    found: dict[str, dict[str, Any]] = {}
    for event in reversed(tuple(events)):
        payload = _field(event, "payload")
        stack: list[Any] = [payload]
        visited = 0
        while stack and visited < 20_000 and len(found) < len(requested):
            value = stack.pop()
            visited += 1
            if isinstance(value, Mapping):
                evidence_id = str(
                    value.get("evidence_id") or value.get("id") or ""
                ).strip()
                requested_id = aliases.get(evidence_id)
                if requested_id and (
                    value.get("artifact_uri")
                    or value.get("artifact_hash")
                    or value.get("target_binding")
                ):
                    found[requested_id] = {
                        "evidence_id": requested_id,
                        "artifact_uri": str(
                            value.get("artifact_uri") or ""
                        ),
                        "artifact_hash": str(
                            value.get("artifact_hash") or ""
                        ),
                        "target_binding": dict(
                            value.get("target_binding") or {}
                        )
                        if isinstance(
                            value.get("target_binding"),
                            Mapping,
                        )
                        else {},
                        "observed_at": str(
                            value.get("observed_at") or ""
                        ),
                        "evidence_type": str(
                            value.get("evidence_type") or ""
                        ),
                        "evidence_shape": str(
                            value.get("evidence_shape") or ""
                        ),
                    }
                stack.extend(value.values())
            elif isinstance(value, (list, tuple)):
                stack.extend(value)
        if len(found) >= len(requested):
            break
    return found


def _field(event: Any, name: str) -> Any:
    return event.get(name) if isinstance(event, Mapping) else getattr(event, name, None)


def _event_tool_result(result: Mapping[str, Any]) -> dict[str, Any]:
    """A bounded audit row; raw output remains behind its artifact/evidence URI."""

    arguments = result.get("request_arguments")
    if isinstance(arguments, Mapping):
        rendered_arguments = json.dumps(
            redact_secrets(dict(arguments)),
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
    else:
        rendered_arguments = str(arguments or "")
    if len(rendered_arguments) > 600:
        rendered_arguments = rendered_arguments[:585] + " ...[truncated]"
    envelope = result.get("envelope")
    projected_envelope: dict[str, Any] = {}
    if isinstance(envelope, Mapping):
        # Keep the signed envelope intact for evidence collection.  It is
        # already a bounded model-facing summary and remains far smaller than
        # raw stdout.  Replacing it with only envelope_id caused the report to
        # publish host_evidence_ref_count=0 while findings cited real evidence.
        projected_envelope = dict(envelope)
    return {
        "call_id": str(result.get("call_id") or ""),
        "tool_id": str(result.get("tool_id") or ""),
        "status": str(result.get("status") or ""),
        "summary": tool_result_summary(result, limit=600),
        "request_arguments_preview": rendered_arguments,
        "argument_fingerprint": str(result.get("argument_fingerprint") or "")
        or host_tool_reuse_key(
            str(result.get("tool_id") or ""),
            arguments,
        ),
        "observation_control": dict(result.get("observation_control") or {})
        if isinstance(result.get("observation_control"), Mapping)
        else {},
        "evidence_refs": list(result.get("evidence_refs") or ())[:8],
        "artifact_refs": dict(list((result.get("artifact_refs") or {}).items())[:4])
        if isinstance(result.get("artifact_refs"), Mapping)
        else {},
        "envelope_id": str(result.get("envelope_id") or ""),
        "envelope": projected_envelope,
        "duration_ms": result.get("duration_ms"),
        "turn_index": result.get("turn_index"),
        "error": str(result.get("error") or "")[:400],
    }


def host_target_event_payload(
    state: HostTargetLoopState,
    *,
    node_id: str,
    include_state: bool = True,
) -> dict[str, Any]:
    state_document = state.model_dump(mode="json")
    domain_ledger = build_canonical_domain_ledger(state)
    settlement = settlement_reading(state)
    recent_results = state.recent_results[-12:]
    if node_id == "tool_actions":
        # A batch event is an audit record for this turn, not a second copy of
        # the rolling context window. Repeating prior turns made one logical
        # tool call appear many times in traces and report counters.
        recent_results = [
            result
            for result in recent_results
            if int(result.get("turn_index") or 0) == int(state.turn_index)
        ]
    elif node_id in {"agent_turn", "verify_claims"}:
        # The preceding tool batch event already owns the result audit rows.
        # Repeating their signed envelopes on every decision doubled the event
        # log and made the events API the slowest report dependency.
        recent_results = []
    payload = {
        "schema_version": "netsec.host_target_session_event/1",
        "transition": node_id,
        "state_sha": hashlib.sha256(
            json.dumps(
                state_document,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest(),
        "engagement_id": state.engagement_id,
        "mission_id": state.mission_id,
        "host_run_id": state.host_run_id,
        "target": state.target,
        "phase_label": state.phase_label,
        "turn_index": state.turn_index,
        "terminal_status": state.terminal_status,
        "hypotheses": state.hypotheses[-32:],
        "obligations": list(state.obligations.values())[:128],
        "evidence_refs": list(dict.fromkeys(state.evidence_refs))[:96],
        "input_points": list(state.input_points)[:128],
        "input_point_count": len(state.input_points),
        "discovered_endpoints": list(state.discovered_endpoints)[:128],
        "discovered_endpoint_count": len(state.discovered_endpoints),
        "visited_endpoints": list(state.visited_endpoints)[:128],
        "visited_endpoint_count": len(set(state.visited_endpoints)),
        "surface_review_records": list(state.surface_review_records)[:64],
        "durable_mutations": list(state.durable_mutations)[-32:],
        "settlement": {
            "schema_version": settlement["schema_version"],
            "complete": settlement["complete"],
            "debt_count": settlement["debt_count"],
            "counts": dict(settlement["counts"]),
        },
        "tool_shortlist": list(state.tool_shortlist)[:32],
        "loaded_skill_names": sorted(str(name) for name in state.loaded_skills)[:64],
        "source_tools_used": list(state.source_tools_used)[:64],
        "source_usage": (
            [
                dict(row)
                for row in state.source_usage
                if int(row.get("turn_index") or 0) == state.turn_index
            ][-32:]
            if node_id == "agent_turn"
            else []
        ),
        "last_decision": dict(state.last_decision),
        "recent_results": [_event_tool_result(result) for result in recent_results],
        "context_metrics": state.context_metrics[-8:],
        "model_usage": dict(state.model_usage),
        "domain_ledger": domain_ledger.summary(),
        "coverage_debt": [
            debt.model_dump(mode="json")
            for debt in domain_ledger.coverage_debt[:96]
        ],
        "domain_verdicts": [
            verdict.model_dump(mode="json")
            for verdict in domain_ledger.verdicts[:96]
        ],
        "domain_findings": [
            finding.model_dump(mode="json")
            for finding in domain_ledger.findings[:96]
        ],
        "budget": model_visible_budget_snapshot(state.budget),
        "metadata": {
            # Checkpoints carry the full typed state; high-frequency product
            # events carry only a bounded recent tail. Older applicability rows
            # remain represented by prior events and are available from the
            # canonical checkpoint/projection.
            "applicability_record_count": len(state.applicability_records),
            "applicability_records": list(state.applicability_records)[-64:],
            "deferred_coverage_record_count": len(
                state.deferred_coverage_records
            ),
            "deferred_coverage_records": list(
                state.deferred_coverage_records
            )[-64:],
            # Context Planner material is part of the Host prompt even before
            # the model chooses a skill_load/knowledge_search.  Publish the
            # bounded seed set separately from measured tool usage so the UI
            # can distinguish "provided" from "the model called the tool".
            "seeded_skill_names": sorted(state.loaded_skills),
            "knowledge_hits": list(state.target_state.get("knowledge_hints") or ())[:6],
            # A source declaration belongs to one decision turn. Repeating the
            # whole accumulated list on every tool/Judge/terminal checkpoint
            # made the attribution ledger count the same use many times.
            "source_usage": (
                [
                    dict(row)
                    for row in state.source_usage
                    if int(row.get("turn_index") or 0) == state.turn_index
                ][-32:]
                if node_id == "agent_turn"
                else []
            ),
        },
    }
    if node_id in {"agent_turn", "verify_claims"}:
        # Decision events are deltas for the UI/audit trail. The LangGraph
        # checkpoint and state endpoint already own the full typed state; copying
        # every obligation/verdict/finding onto every turn made /events tens of
        # megabytes and multiple seconds slow.
        payload["hypotheses"] = [
            {
                key: row.get(key)
                for key in (
                    "id",
                    "claim",
                    "claim_class",
                    "target",
                    "method",
                    "location",
                    "parameter",
                    "status",
                    "evidence_refs",
                    "reason",
                )
                if row.get(key) not in (None, "", [], {})
            }
            for row in state.hypotheses[-16:]
            if isinstance(row, Mapping)
        ]
        payload["obligations"] = [
            {
                key: row.get(key)
                for key in (
                    "id",
                    "source_hypothesis_id",
                    "claim_kind",
                    "claim_class",
                    "target",
                    "method",
                    "parameter",
                    "status",
                    "evidence_refs",
                    "reason",
                    "duplicate_of",
                    "retry_open",
                )
                if row.get(key) not in (None, "", [], {})
            }
            for row in list(state.obligations.values())[-48:]
            if isinstance(row, Mapping)
        ]
        payload["evidence_refs"] = []
        payload["input_points"] = []
        payload["discovered_endpoints"] = []
        payload["visited_endpoints"] = []
        payload["surface_review_records"] = []
        payload["durable_mutations"] = []
        payload["coverage_debt"] = []
        payload["domain_verdicts"] = []
        payload["domain_findings"] = []
        if node_id == "verify_claims":
            # Verification deltas carry the judgement rows below. The canonical
            # ledger remains in the checkpoint/state endpoint instead of being
            # copied wholesale onto every claim batch.
            payload["recent_results"] = []
            payload["evidence_refs"] = []
            payload["input_points"] = []
            payload["discovered_endpoints"] = []
            payload["visited_endpoints"] = []
            payload["surface_review_records"] = []
            payload["durable_mutations"] = []
            payload["metadata"]["applicability_records"] = []
            payload["metadata"]["source_usage"] = []
    if node_id not in {
        "initialize",
        "agent_turn",
        "verify_claims",
        "finish",
        "cancelled",
        "budget_exhausted",
        "contract_repair_exhausted",
        "gate_resolved",
    }:
        # Tool batches are audit deltas, not another copy of the workboard.
        # Repeating all hypotheses, obligations, debt and ledger arrays on every
        # tool event made the durable event log grow with the square of the run.
        for key in (
            "hypotheses",
            "obligations",
            "input_points",
            "discovered_endpoints",
            "visited_endpoints",
            "surface_review_records",
            "durable_mutations",
            "coverage_debt",
            "domain_verdicts",
            "domain_findings",
        ):
            payload[key] = []
    if node_id in {
        "finish",
        "cancelled",
        "budget_exhausted",
        "contract_repair_exhausted",
    }:
        # Report truth is frozen at meaningful report boundaries, not copied
        # into every high-frequency verify/tool event. The terminal snapshot is
        # also available through the Host state/report projection.
        report_snapshot = build_host_report_snapshot(state, domain_ledger)
        payload["report_snapshot"] = report_snapshot.model_dump(mode="json")
        # The snapshot already contains the canonical verdict, finding,
        # evidence and debt collections. Keep only compact workboard identity
        # beside it rather than duplicating every ledger row in the same event.
        payload["evidence_refs"] = []
        payload["input_points"] = []
        payload["discovered_endpoints"] = []
        payload["visited_endpoints"] = []
        payload["surface_review_records"] = []
        payload["durable_mutations"] = []
        payload["coverage_debt"] = []
        payload["domain_verdicts"] = []
        payload["domain_findings"] = []
    elif node_id == "verify_claims":
        # Judge batches are report-worthy transitions. Persist the compact
        # canonical projection here so active and pre-terminal-failure reports
        # can read the same finding/verdict/debt collections as the terminal
        # snapshot without carrying evidence bodies on every turn.
        payload["report_projection"] = compact_host_report_projection(
            build_host_report_snapshot(state, domain_ledger)
        )
    if include_state:
        payload["state"] = state_document
    if node_id == "verify_claims":
        payload["target_phase"] = "verify"
        payload["task_id"] = host_target_task_id(
            state.engagement_id,
            state.host_run_id,
        )
        payload["evidence_judgements"] = _host_judgement_rows(state)
    return payload


def _host_judgement_rows(
    state: HostTargetLoopState,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    source = state.last_judge_feedback or state.judge_feedback[-48:]
    for verdict in source:
        obligation_id = str(
            verdict.get("obligation_id")
            or verdict.get("obligation_ref")
            or ""
        ).strip()
        if not obligation_id:
            continue
        obligation = state.obligations.get(obligation_id, {})
        status = str(
            verdict.get("status") or verdict.get("verdict") or ""
        ).strip()
        if not status:
            continue
        objective_coverage = obligation_id.startswith("obligation:objective:")
        claim_class = str(
            (
                obligation.get("claim_class")
                or obligation.get("class")
                or verdict.get("class")
                or verdict.get("category")
            )
            if objective_coverage
            else (
                verdict.get("class")
                or verdict.get("category")
                or obligation.get("claim_class")
                or obligation.get("class")
            )
            or ""
        ).strip()
        evidence_refs = _string_values(
            verdict.get("evidence_refs")
            or verdict.get("evidence_ref")
        )
        evidence_shape = str(verdict.get("evidence_shape") or "").strip()
        evidence_shapes = _string_values(
            verdict.get("evidence_shapes")
            or verdict.get("shapes")
        )
        if not evidence_shape:
            for evidence_ref in evidence_refs:
                record = state.evidence_index.get(evidence_ref, {})
                evidence_shape = str(
                    record.get("evidence_shape")
                    or record.get("shape")
                    or (
                        (record.get("evidence_shapes") or [""])[0]
                        if isinstance(
                            record.get("evidence_shapes"),
                            (list, tuple),
                        )
                        else record.get("evidence_shapes")
                    )
                    or ""
                ).strip()
                if evidence_shape:
                    break
        if not evidence_shapes and evidence_shape:
            evidence_shapes = [evidence_shape]
        missing = _string_values(verdict.get("missing"))
        sensitivity_basis = _string_values(
            verdict.get("sensitivity_basis")
            or verdict.get("sensitivity")
            or verdict.get("basis")
        )
        row = {
            "claim_id": obligation_id,
            "channel_id": obligation_id,
            "claim": str(
                verdict.get("claim")
                or obligation.get("claim")
                or obligation.get("title")
                or ""
            ),
            "status": status,
            "class": claim_class,
            "category": claim_class,
            "target": str(
                verdict.get("target")
                or obligation.get("target")
                or state.target
            ),
            "method": str(
                verdict.get("method") or obligation.get("method") or ""
            ),
            "parameter": str(
                verdict.get("parameter")
                or verdict.get("param")
                or obligation.get("parameter")
                or obligation.get("param")
                or ""
            ),
            "evidence_refs": evidence_refs,
            "evidence_shape": (
                evidence_shape
                or (evidence_shapes[0] if evidence_shapes else "")
                or obligation.get("evidence_shape")
                or (
                    (obligation.get("evidence_shapes") or [""])[0]
                    if isinstance(
                        obligation.get("evidence_shapes"),
                        (list, tuple),
                    )
                    else obligation.get("evidence_shapes")
                )
                or ""
            ),
            "evidence_shapes": evidence_shapes,
            "missing": missing,
            "reason": str(verdict.get("reason") or ""),
            "claim_kind": (
                "coverage"
                if objective_coverage
                else str(
                    verdict.get("claim_kind")
                    or obligation.get("claim_kind")
                    or "finding"
                )
            ),
            "decided_by": "host_evidence_judge",
            # Host Judge claims are target observations.  A private
            # ``target_evidence`` token here bypassed the canonical evidence
            # lifecycle gate and made accepted Host evidence read as zero.
            "information_source": "observation",
        }
        if sensitivity_basis:
            row["sensitivity_basis"] = sensitivity_basis
        self_review = verdict.get("self_review")
        if isinstance(self_review, Mapping):
            row["self_review"] = dict(self_review)
        counterexample = verdict.get("counterexample")
        if isinstance(counterexample, Mapping):
            row["counterexample"] = dict(counterexample)
        rows.append(row)
    return rows


def _string_values(value: Any) -> list[str]:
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
