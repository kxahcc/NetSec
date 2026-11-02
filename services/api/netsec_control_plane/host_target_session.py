"""Authoritative state helpers for the persistent Host target session."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any

from netsec_agent_framework.host_target_loop import HostTargetLoopState
from netsec_v2_contracts import ContractViolation

from .class_vocabulary import class_alias, is_vulnerability_class
from .objective_scope import ObjectiveScope


HOST_TARGET_LOOP_EVENT_TYPES = {
    "initialize": "host.session.started",
    "agent_turn": "host.agent_turn.completed",
    "tool_actions": "host.tool_batch.completed",
    "human_gate": "host.gate.requested",
    "verify_claims": "host.evidence.judged",
    "finish": "host.session.finished",
    "cancelled": "host.session.cancelled",
    "budget_exhausted": "host.session.budget_exhausted",
    "gate_resolved": "host.gate.resolved",
}

_HOST_TARGET_EVENT_TYPE_SET = frozenset(HOST_TARGET_LOOP_EVENT_TYPES.values())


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
    hypotheses: list[dict[str, Any]] = []
    prerequisite_context: list[dict[str, Any]] = []
    candidate_surfaces: list[dict[str, Any]] = []
    excluded_surface_candidates: list[dict[str, Any]] = []
    objective_scope = ObjectiveScope.parse(
        handoff.scope_snapshot.objectives
    )
    scoped_objective = bool(
        objective_scope.explicit
        or objective_scope.excluded_categories
    )

    def add_obligation(row: dict[str, Any]) -> dict[str, Any]:
        obligation_class = str(
            row.get("claim_class") or ""
        ).strip()
        if scoped_objective:
            prerequisite = {
                item.lower()
                for item in objective_scope.prerequisite_categories
            }
            if (
                obligation_class.lower() in prerequisite
                and not objective_scope.allows_completion(
                    obligation_class
                )
            ):
                prerequisite_context.append(
                    {
                        "claim_class": obligation_class,
                        "claim": row.get("claim") or "",
                        "target": row.get("target") or target_value,
                        "evidence_refs": _string_values(
                            row.get("evidence_refs")
                        ),
                    }
                )
                return row
            if not objective_scope.allows_completion(obligation_class):
                row = {
                    **row,
                    "status": "not_attempted",
                    "missing": [],
                    "reason": (
                        f"objective_out_of_scope:{obligation_class}"
                    ),
                    "retry_open": False,
                }
        row_class = str(row.get("claim_class") or "").strip().lower()
        row_target = str(row.get("target") or "").strip().lower()
        row_method = str(row.get("method") or "").strip().upper()
        row_parameter = str(row.get("parameter") or "").strip()
        existing_id = next(
            (
                obligation_id
                for obligation_id, existing in obligations.items()
                if str(
                    existing.get("claim_class") or ""
                ).strip().lower()
                == row_class
                and str(existing.get("target") or "").strip().lower()
                == row_target
                and (
                    not str(existing.get("method") or "").strip()
                    or not row_method
                    or str(existing.get("method") or "").strip().upper()
                    == row_method
                )
                and (
                    not str(existing.get("parameter") or "").strip()
                    or not row_parameter
                    or str(existing.get("parameter") or "").strip()
                    == row_parameter
                )
            ),
            "",
        )
        if not existing_id:
            obligations[str(row["id"])] = row
            return row
        existing = obligations[existing_id]
        merged = {**row, **existing}
        for key, value in row.items():
            current = merged.get(key)
            if current is None or current == "" or current == [] or current == {}:
                merged[key] = value
        obligations[existing_id] = {
            **merged,
            "evidence_refs": list(
                dict.fromkeys(
                    (
                        *_string_values(existing.get("evidence_refs")),
                        *_string_values(row.get("evidence_refs")),
                    )
                )
            ),
        }
        return obligations[existing_id]

    for hypothesis in handoff.asm_hypotheses:
        claim_class = class_alias(hypothesis.claim_code)
        surface_row = {
            "surface_id": hypothesis.hypothesis_id,
            "claim_class": claim_class,
            "claim": hypothesis.claim,
            "target": hypothesis.target_binding or target_value,
            "why": list(hypothesis.why),
            "evidence_refs": [
                ref.evidence_id for ref in hypothesis.evidence_refs
            ],
            "source": "asm_hypothesis",
        }
        if not is_vulnerability_class(claim_class):
            candidate_surfaces.append(surface_row)
            continue
        obligation_id = stable_host_obligation_id(
            "hypothesis",
            hypothesis.hypothesis_id,
        )
        row = {
            "id": obligation_id,
            "claim_class": claim_class,
            "claim_kind": "hypothesis",
            "claim": hypothesis.claim,
            "target": hypothesis.target_binding or target_value,
            "status": "pending",
            "why": list(hypothesis.why),
            "evidence_criteria": list(hypothesis.evidence_criteria),
            "falsification_criteria": list(hypothesis.falsification_criteria),
            "suggested_probes": list(hypothesis.suggested_probes),
            "required_depth": hypothesis.required_depth,
            "evidence_refs": [
                ref.evidence_id for ref in hypothesis.evidence_refs
            ],
        }
        stored_row = add_obligation(row)
        hypotheses.append(
            stored_row | {"id": hypothesis.hypothesis_id}
        )
    for candidate in handoff.hypotheses:
        claim_class = class_alias(candidate.category)
        row = {
            "surface_id": candidate.finding_id,
            "claim_class": claim_class,
            "claim_kind": candidate.channel_type or "candidate",
            "claim": candidate.title,
            "target": candidate.url or target_value,
            "parameter": candidate.param,
            "method": candidate.method,
            "evidence_refs": [
                ref.evidence_id for ref in candidate.evidence_refs
            ],
            "source": "candidate_finding",
        }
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
            excluded_surface_candidates.append(row)
        else:
            candidate_surfaces.append(row)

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

    deduped_hypotheses: list[dict[str, Any]] = []
    for row in hypotheses:
        existing = next(
            (
                item
                for item in deduped_hypotheses
                if str(item.get("claim_class") or "").strip().lower()
                == str(row.get("claim_class") or "").strip().lower()
                and str(item.get("target") or "").strip().lower()
                == str(row.get("target") or "").strip().lower()
                and (
                    not str(item.get("method") or "").strip()
                    or not str(row.get("method") or "").strip()
                    or str(item.get("method") or "").strip().upper()
                    == str(row.get("method") or "").strip().upper()
                )
                and (
                    not str(item.get("parameter") or "").strip()
                    or not str(row.get("parameter") or "").strip()
                    or str(item.get("parameter") or "").strip()
                    == str(row.get("parameter") or "").strip()
                )
            ),
            None,
        )
        if existing is None:
            deduped_hypotheses.append(dict(row))
            continue
        merged = {**row, **existing}
        for key, value in row.items():
            current = merged.get(key)
            if current is None or current == "" or current == [] or current == {}:
                merged[key] = value
        merged["source_ids"] = list(
            dict.fromkeys(
                (
                    *_string_values(existing.get("source_ids")),
                    str(existing.get("id") or ""),
                    str(row.get("id") or ""),
                )
            )
        )
        existing.clear()
        existing.update(merged)
    hypotheses = deduped_hypotheses

    evidence_refs = {
        ref.evidence_id: {
            "evidence_id": ref.evidence_id,
            "artifact_uri": ref.artifact_uri,
            "artifact_hash": ref.artifact_hash,
            "observed_at": ref.observed_at.isoformat() if ref.observed_at else "",
        }
        for ref in (
            *handoff.evidence_refs,
            *handoff.chain_evidence_refs,
        )
        if ref.evidence_id
    }
    return HostTargetLoopState(
        engagement_id=str(host_run.engagement_id),
        mission_id=str(host_run.mission_id or ""),
        host_run_id=str(host_run.run_id),
        target=target_value,
        scope_snapshot_id=str(handoff.scope_snapshot.snapshot_id),
        risk_mode=str(getattr(handoff.risk_mode, "value", handoff.risk_mode)),
        objective_scope={
            "objective": str(handoff.scope_snapshot.objectives or ""),
            "proof_channels": list(handoff.scope_snapshot.proof_channels),
            "approved_asset_ids": list(handoff.approved_asset_ids),
            **objective_scope.to_payload(),
        },
        target_state={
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
        },
        hypotheses=hypotheses,
        obligations=obligations,
        evidence_refs=list(evidence_refs),
        evidence_index=evidence_refs,
        project_memory=[
            {"kind": "handoff_service_finding", **dict(item)}
            for item in handoff.service_findings[:24]
        ],
        budget={
            "max_tool_calls": 256,
            "max_turns": 32,
            "scope": "host_target_session",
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
        if str(_field(event, "run_id") or "") != run_id:
            continue
        if str(_field(event, "event_type")) not in _HOST_TARGET_EVENT_TYPE_SET:
            continue
        payload = _field(event, "payload")
        payload = payload if isinstance(payload, Mapping) else {}
        raw_state = payload.get("state")
        if not isinstance(raw_state, Mapping):
            continue
        try:
            state = HostTargetLoopState.model_validate(dict(raw_state))
        except ValueError:
            continue
        if state.host_run_id == run_id and state.engagement_id == engagement_id:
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


def host_target_event_payload(
    state: HostTargetLoopState,
    *,
    node_id: str,
    include_state: bool = True,
) -> dict[str, Any]:
    state_document = state.model_dump(mode="json")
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
        "recent_results": state.recent_results[-12:],
        "context_metrics": state.context_metrics[-8:],
        "model_usage": dict(state.model_usage),
        "budget": dict(state.budget),
    }
    if include_state:
        payload["state"] = state_document
    if node_id == "verify_claims":
        payload["host_stage_node"] = "host_evidence_judge"
        payload["task_id"] = (
            f"host_stage.{state.engagement_id}.{state.host_run_id}.run_agent"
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
        claim_class = str(
            verdict.get("class")
            or verdict.get("category")
            or obligation.get("claim_class")
            or obligation.get("class")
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
            "claim_kind": str(
                verdict.get("claim_kind")
                or obligation.get("claim_kind")
                or "finding"
            ),
            "decided_by": "host_evidence_judge",
            "information_source": "target_evidence",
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
