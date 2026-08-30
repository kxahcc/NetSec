"""Workspace state-machine Host runner skeleton (C-2c runtime step 1).

This module is a dry-run scaffold.  It does not yet integrate with the control
plane, model providers, or tool execution; it only exercises the pure state
machine loop so the runtime wiring can be added behind the feature flag later.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from .workspace_state import (
    CANDIDATE,
    CONFIRMED,
    DEGRADED,
    VALIDATION_NONE,
    Channel,
    WorkspaceState,
)
from .workspace_state_engine import (
    StateSnapshot,
    apply_model_turn,
    evaluate_state,
    required_depth_for,
)
from .finalize_gate import apply_finalize_decision
from .evidence_promotion import record_tool_envelopes

ModelTurnCallback = Callable[[StateSnapshot, WorkspaceState], Mapping[str, Any]]
ToolCallback = Callable[[Sequence[Any], WorkspaceState], Sequence[Mapping[str, Any]]]
EventCallback = Callable[[Sequence[Mapping[str, Any]]], None]


@dataclass
class RunnerOutcome:
    state: WorkspaceState
    turns: int = 0
    finalized: bool = False
    errors: tuple[str, ...] = ()
    blockers: tuple[dict[str, Any], ...] = ()
    tool_results: int = 0


def _prefix_and_suffix(ref: str) -> tuple[str, str]:
    text = str(ref).strip()
    if ":" not in text:
        return "", text
    prefix, suffix = text.split(":", 1)
    return prefix.strip(), suffix.strip()


def _category_for_ref(ref: str) -> str:
    lowered = ref.lower()
    for token, category in (
        ("sqli", "sqli"),
        ("xss", "xss"),
        ("command", "command_injection"),
        ("exec", "command_injection"),
        ("upload", "upload"),
        ("lfi", "lfi"),
        ("file-inclusion", "lfi"),
        ("fi", "lfi"),
        ("csrf", "csrf"),
        ("login", "auth"),
        ("creds", "auth"),
        ("auth", "auth"),
    ):
        if token in lowered:
            return category
    return "other"


def build_initial_state(
    engagement_id: str,
    definitions: Mapping[str, Any],
    *,
    coverage_depth: str = "standard",
    budget: Mapping[str, Any] | None = None,
    candidate_refs: Sequence[str] = (),
    seeded_module_ids: Sequence[str] = (),
    seeded_channels: Sequence[Mapping[str, Any]] = (),
) -> WorkspaceState:
    state = WorkspaceState(
        engagement_id=engagement_id,
        phase="recon",
        coverage_depth=coverage_depth,
        budget=dict(budget or {}),
        seeded_module_ids=[str(item) for item in seeded_module_ids if str(item).strip()],
    )
    for ref in candidate_refs:
        prefix, suffix = _prefix_and_suffix(ref)
        if not suffix or suffix.lower() == "none":
            continue
        category = _category_for_ref(ref)
        required = required_depth_for(definitions, coverage_depth, category)
        state.channels[ref] = Channel(
            channel_id=ref,
            category=category,
            target="",
            status=CANDIDATE,
            validation_depth=VALIDATION_NONE,
            required_depth=required,
            seed_source=prefix or "candidate",
        )
    for spec in seeded_channels:
        if not isinstance(spec, Mapping):
            continue
        channel_id = str(
            spec.get("finding_id") or spec.get("channel_id") or spec.get("id") or ""
        ).strip()
        if not channel_id:
            continue
        category = str(spec.get("category") or _category_for_ref(channel_id)).strip()
        target = str(spec.get("url") or spec.get("target") or "").strip()
        required = required_depth_for(definitions, coverage_depth, category)
        if channel_id in state.channels:
            channel = state.channels[channel_id]
            state.channels[channel_id] = Channel(
                channel_id=channel.channel_id,
                category=category or channel.category,
                target=target or channel.target,
                status=channel.status,
                evidence_refs=channel.evidence_refs,
                validation_depth=channel.validation_depth,
                required_depth=required,
                seed_source=str(spec.get("source") or channel.seed_source or "handoff"),
                attempt_count=channel.attempt_count,
                last_error=channel.last_error,
            )
            continue
        state.channels[channel_id] = Channel(
            channel_id=channel_id,
            category=category,
            target=target,
            status=CANDIDATE,
            validation_depth=VALIDATION_NONE,
            required_depth=required,
            seed_source=str(spec.get("source") or "handoff"),
        )
    return state


class WorkspaceStateMachineRunner:
    def __init__(self, definitions: Mapping[str, Any]) -> None:
        self.definitions = definitions

    def run(
        self,
        state: WorkspaceState,
        *,
        llm_callback: ModelTurnCallback,
        tool_callback: ToolCallback | None = None,
        event_callback: EventCallback | None = None,
        max_turns: int = 48,
    ) -> RunnerOutcome:
        errors: list[str] = []
        blockers: tuple[dict[str, Any], ...] = ()
        tool_results = 0
        turns = 0
        for _ in range(max(1, max_turns)):
            snapshot = evaluate_state(state, self.definitions)
            if state.phase == "finalize":
                break
            turns += 1
            try:
                turn = dict(llm_callback(snapshot, state) or {})
            except Exception as exc:  # noqa: BLE001 - skeleton must not crash on callback failure
                message = f"llm_callback failed: {type(exc).__name__}: {exc}"
                errors.append(message)
                if event_callback is not None:
                    event_callback(({"event_type": "workspace.turn_recorded", "payload": {"decision": "", "phase": state.phase, "errors": [message]}},))
                break
            state, turn_errors, journal = apply_model_turn(state, turn, self.definitions)
            errors.extend(turn_errors)
            if event_callback is not None:
                events = [{
                    "event_type": "workspace.turn_recorded",
                    "payload": {
                        "decision": str(turn.get("decision") or ""),
                        "phase": state.phase,
                        "errors": list(turn_errors),
                        "action_count": len(turn.get("actions") or ()),
                        "channel_update_count": len(turn.get("channel_updates") or ()),
                        "finding_update_count": len(turn.get("finding_updates") or ()),
                    },
                }]
                events.extend(_workspace_event(item) for item in journal)
                event_callback(tuple(events))
            if str(turn.get("decision") or "").strip().lower() == "finalize":
                state, blockers, allowed = apply_finalize_decision(state, turn, self.definitions)
                if allowed:
                    return RunnerOutcome(state=state, turns=turns, finalized=True, errors=tuple(errors), blockers=blockers, tool_results=tool_results)
                continue
            actions = tuple(turn.get("actions") or ())
            if actions and tool_callback is not None:
                try:
                    envelopes = tool_callback(actions, state) or ()
                    previous_evidence_ids = set(state.evidence)
                    state = record_tool_envelopes(state, envelopes)
                    if event_callback is not None:
                        evidence_events = [
                            {"event_type": "workspace.evidence_recorded", "payload": evidence}
                            for evidence_id, evidence in state.evidence.items()
                            if evidence_id not in previous_evidence_ids
                        ]
                        if evidence_events:
                            event_callback(tuple(evidence_events))
                        try:
                            from .workspace_live_projector import project_signal_findings

                            signal_events = [
                                {"payload": {"tool_result_envelopes": [evidence.get("raw_envelope") or evidence]}}
                                for evidence_id, evidence in state.evidence.items()
                                if isinstance(evidence, dict)
                                and evidence_id not in previous_evidence_ids
                                and (evidence.get("raw_envelope") or evidence)
                            ]
                            projected = project_signal_findings(signal_events)
                            if projected:
                                event_callback(tuple(projected))
                        except Exception as exc:  # noqa: BLE001 - signal projection is best-effort
                            if event_callback is not None:
                                event_callback((
                                    {
                                        "event_type": "workspace.turn_recorded",
                                        "payload": {
                                            "decision": "continue",
                                            "phase": state.phase,
                                            "errors": [f"signal projection failed: {type(exc).__name__}: {exc}"],
                                        },
                                    },
                                ))
                    tool_results += len(actions)
                except Exception as exc:  # noqa: BLE001 - dry-run scaffold
                    message = f"tool_callback failed: {type(exc).__name__}: {exc}"
                    errors.append(message)
                    if event_callback is not None:
                        event_callback(({"event_type": "workspace.turn_recorded", "payload": {"decision": str(turn.get("decision") or ""), "phase": state.phase, "errors": [message]}},))
        if state.phase != "finalize" and any(channel.status == CONFIRMED for channel in state.channels.values()):
            state = _force_budget_finalize(state)
            return RunnerOutcome(state=state, turns=turns, finalized=True, errors=tuple(errors), blockers=blockers, tool_results=tool_results)
        return RunnerOutcome(state=state, turns=turns, finalized=state.phase == "finalize", errors=tuple(errors), blockers=blockers, tool_results=tool_results)


def _workspace_event(entry: Mapping[str, Any]) -> dict[str, Any]:
    kind = str(entry.get("entity_kind") or "")
    entity_id = str(entry.get("entity_id") or "")
    payload = {
        "status": entry.get("status"),
        "validation_depth": entry.get("validation_depth"),
        "evidence_refs": list(entry.get("evidence_refs") or ()),
        "reason": str(entry.get("reason") or ""),
        "title": str(entry.get("title") or ""),
        "category": str(entry.get("category") or ""),
        "target": str(entry.get("target") or ""),
        "level": str(entry.get("level") or ""),
    }
    if kind == "finding":
        payload["finding_id"] = entity_id
        return {"event_type": "workspace.finding_promoted", "payload": payload}
    payload["channel_id"] = entity_id
    return {"event_type": "workspace.channel_updated", "payload": payload}


def _force_budget_finalize(state: WorkspaceState) -> WorkspaceState:
    for channel_id, channel in state.channels.items():
        if channel.status == CANDIDATE:
            state.channels[channel_id] = Channel(
                channel_id=channel.channel_id,
                category=channel.category,
                target=channel.target,
                status=DEGRADED,
                evidence_refs=channel.evidence_refs,
                degraded_reason="budget_exhausted",
                validation_depth=channel.validation_depth,
                required_depth=channel.required_depth,
                seed_source=channel.seed_source,
                attempt_count=channel.attempt_count,
                last_error=channel.last_error,
            )
    state.phase = "finalize"
    return state
