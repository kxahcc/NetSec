"""Cross-host attack-chain read projection.

``attack_correlator`` produces attack-path *hypotheses*; this module turns a
historical events into a durable, ordered chain projection.  Runtime V3 owns
new execution; this module no longer creates tasks or starts Host runs.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AgentEvent, AttackPath

from .event_emitter import emit_control_plane_event


ChainStepStatus = Literal["pending", "current", "validated", "failed", "blocked"]
ChainStatus = Literal["created", "running", "completed", "blocked", "failed"]


class AttackChainStep(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    step_id: str
    order: int = Field(ge=1)
    kind: str = "asset"
    value: str = Field(min_length=1)
    asset_id: str = ""
    detail: str = ""
    status: ChainStepStatus = "pending"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class AttackChainExecution(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.attack_chain/1"] = "netsec.attack_chain/1"
    chain_id: str
    engagement_id: str
    path_id: str
    title: str
    rationale: str = ""
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    priority: str = "medium"
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    steps: tuple[AttackChainStep, ...] = Field(default_factory=tuple)
    current_step_id: str = ""
    status: ChainStatus = "created"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AttackChainAdvanceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step_id: str = Field(min_length=1, max_length=160)
    status: Literal["validated", "failed", "blocked"] = "validated"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    note: str = Field(default="", max_length=800)


class AttackChainRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    note: str = Field(default="", max_length=800)


def chain_from_path(*, engagement_id: str, path: AttackPath) -> AttackChainExecution:
    steps = tuple(
        AttackChainStep(
            step_id=f"step_{path.path_id}_{step.order}",
            order=step.order,
            kind=step.kind,
            value=step.value,
            asset_id=step.asset_id,
            detail=step.detail,
            status="current" if step.order == 1 else "pending",
        )
        for step in path.chain
    )
    return AttackChainExecution(
        chain_id=f"chain_{uuid.uuid4().hex[:16]}",
        engagement_id=engagement_id,
        path_id=path.path_id,
        title=path.title,
        rationale=path.rationale,
        confidence=path.confidence,
        priority=path.priority,
        asset_ids=path.asset_ids,
        steps=steps,
        current_step_id=steps[0].step_id if steps else "",
        status="created" if steps else "blocked",
        evidence_refs=tuple(ref.evidence_id for ref in path.evidence_refs),
    )


def rollback_attack_chain(chain: AttackChainExecution, *, note: str = "") -> AttackChainExecution:
    """Move the chain back to the previous step for retry/repair."""

    steps = list(chain.steps)
    index = next(
        (
            i
            for i, step in enumerate(steps)
            if step.step_id == chain.current_step_id
        ),
        None,
    )
    if index is None or index == 0:
        return chain.model_copy(update={"status": "blocked"})
    current = steps[index]
    previous = steps[index - 1]
    updated_steps = list(steps)
    updated_steps[index] = current.model_copy(
        update={
            "status": "blocked",
            "detail": (note.strip() or current.detail)[:500],
        }
    )
    updated_steps[index - 1] = previous.model_copy(update={"status": "current"})
    return chain.model_copy(
        update={
            "steps": tuple(updated_steps),
            "current_step_id": previous.step_id,
            "status": "running",
            "updated_at": datetime.now(timezone.utc),
        }
    )


def build_attack_chains_from_events(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
) -> tuple[AttackChainExecution, ...]:
    chains: dict[str, AttackChainExecution] = {}
    for event in events:
        if event.event_type not in {
            "attack_chain.created",
            "attack_chain.advanced",
            "attack_chain.completed",
            "attack_chain.rolled_back",
        }:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "attack_chain.created":
            raw = payload.get("chain")
            try:
                chain = AttackChainExecution.model_validate(raw)
            except Exception:
                continue
            if chain.engagement_id == engagement_id:
                chains[chain.chain_id] = chain
            continue
        if event.event_type == "attack_chain.rolled_back":
            raw = payload.get("chain")
            if not isinstance(raw, dict):
                continue
            try:
                chain = AttackChainExecution.model_validate(raw)
            except Exception:
                continue
            if chain.engagement_id == engagement_id and chain.chain_id in chains:
                chains[chain.chain_id] = chain
            continue
        chain_id = str(payload.get("chain_id") or "")
        current = chains.get(chain_id)
        if current is None:
            continue
        if event.event_type == "attack_chain.completed":
            chains[chain_id] = current.model_copy(
                update={"status": "completed", "updated_at": event.created_at}
            )
            continue
        step_id = str(payload.get("step_id") or "")
        status = str(payload.get("status") or "validated")
        evidence = tuple(str(item) for item in payload.get("evidence_refs") or ())
        steps = []
        current_step_id = current.current_step_id
        for step in current.steps:
            if step.step_id == step_id:
                steps.append(
                    step.model_copy(
                        update={
                            "status": status,
                            "evidence_refs": tuple(dict.fromkeys((*step.evidence_refs, *evidence))),
                        }
                    )
                )
            else:
                steps.append(step)
        if status == "validated":
            next_step = next(
                (step for step in steps if step.status == "pending"),
                None,
            )
            if next_step is not None:
                steps = [
                    step.model_copy(update={"status": "current"})
                    if step.step_id == next_step.step_id
                    else step
                    for step in steps
                ]
                current_step_id = next_step.step_id
        chain_status: ChainStatus = "running"
        if status == "failed":
            chain_status = "failed"
        elif status == "blocked":
            chain_status = "blocked"
        elif all(step.status == "validated" for step in steps) and steps:
            chain_status = "completed"
        chains[chain_id] = current.model_copy(
            update={
                "steps": tuple(steps),
                "current_step_id": current_step_id,
                "status": chain_status,
                "evidence_refs": tuple(
                    dict.fromkeys((*current.evidence_refs, *evidence))
                ),
                "updated_at": event.created_at,
            }
        )
    return tuple(sorted(chains.values(), key=lambda chain: chain.created_at))


def materialize_attack_chains(
    store: Any,
    engagement_id: str,
    *,
    actor_id: str,
) -> tuple[AgentEvent, ...]:
    """Create one chain per cross-host attack path, idempotently."""

    assessment = store.get_web_assessment(engagement_id)
    if assessment is None:
        return ()
    existing_path_ids = {
        str(chain.path_id)
        for chain in build_attack_chains_from_events(
            engagement_id=engagement_id,
            events=store.list_events(engagement_id),
        )
    }
    events: list[AgentEvent] = []
    for path in assessment.attack_paths:
        if len(path.asset_ids) <= 1:
            continue
        if path.path_id in existing_path_ids:
            continue
        chain = chain_from_path(engagement_id=engagement_id, path=path)
        events.append(
            emit_control_plane_event(store,
                engagement_id,
                event_type="attack_chain.created",
                actor=actor_id,
                payload={"chain": chain.model_dump(mode="json")},
            )
        )
    return tuple(events)


def advance_attack_chain(
    store: Any,
    engagement_id: str,
    chain_id: str,
    request: AttackChainAdvanceRequest,
) -> tuple[AttackChainExecution, tuple[AgentEvent, ...]]:
    chains = build_attack_chains_from_events(
        engagement_id=engagement_id,
        events=store.list_events(engagement_id),
    )
    chain = next((item for item in chains if item.chain_id == chain_id), None)
    if chain is None:
        raise ValueError(f"unknown attack chain {chain_id}")
    if chain.status == "completed":
        raise ValueError(f"attack chain {chain_id} is already completed")
    if chain.current_step_id != request.step_id:
        raise ValueError(
            f"attack chain {chain_id} is at step {chain.current_step_id}, not {request.step_id}"
        )
    events = [
        emit_control_plane_event(store,
            engagement_id,
            event_type="attack_chain.advanced",
            actor=request.actor_id,
            payload={
                "chain_id": chain_id,
                "step_id": request.step_id,
                "status": request.status,
                "evidence_refs": list(request.evidence_refs),
                "note": request.note,
            },
        )
    ]
    updated = build_attack_chains_from_events(
        engagement_id=engagement_id,
        events=store.list_events(engagement_id),
    )
    updated_chain = next((item for item in updated if item.chain_id == chain_id), chain)
    if updated_chain.status == "completed":
        events.append(
            emit_control_plane_event(store,
                engagement_id,
                event_type="attack_chain.completed",
                actor=request.actor_id,
                payload={"chain_id": chain_id, "note": request.note},
            )
        )
        updated_chain = updated_chain.model_copy(update={"status": "completed"})
    return updated_chain, tuple(events)
