"""Event-sourced workspace state + data-driven state machine (V2-C-1).

Landing of the Section-3 design in parallel-write mode:

* a single factual state (channels / findings / hypotheses / journal) plus the
  state-machine rules that guarantee coverage (legal transitions, a completion
  invariant, and strict-but-tolerant contract parsing);
* written alongside the existing event projection, but NOT yet the read source;
* the completion invariant is implemented and unit-tested here, but is not
  wired into finalize until C-2/C-6.

The rules are data-driven (status vocabulary + alias table + forward-transition
table), not a stack of per-entity ``if`` checks.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .claim_registry import (
    CHANNEL_REF_KEYS,
    SURFACE_REF_KEYS,
    UNCLASSIFIED,
    declared_claim_facts,
    ref_token,
)

# ---- canonical status vocabulary ------------------------------------------

CANDIDATE = "candidate"
CONFIRMED = "confirmed"
REFUTED = "refuted"
DEGRADED = "degraded"

TERMINAL_STATUSES: frozenset[str] = frozenset({CONFIRMED, REFUTED, DEGRADED})

VALIDATION_NONE = "none"
VALIDATION_EVIDENCE_ONLY = "evidence_only"
VALIDATION_COMMAND_PRIMITIVE = "command_primitive"
VALIDATION_L4_CONTROL = "l4_control"
VALIDATION_L5_IMPACT = "l5_impact"

VALIDATION_DEPTHS: tuple[str, ...] = (
    VALIDATION_NONE,
    VALIDATION_EVIDENCE_ONLY,
    VALIDATION_COMMAND_PRIMITIVE,
    VALIDATION_L4_CONTROL,
    VALIDATION_L5_IMPACT,
)

_VALIDATION_DEPTH_RANK: Mapping[str, int] = {
    depth: index for index, depth in enumerate(VALIDATION_DEPTHS)
}

_VALIDATION_DEPTH_ALIASES: Mapping[str, str] = {
    "none": VALIDATION_NONE,
    "info": VALIDATION_EVIDENCE_ONLY,
    "information": VALIDATION_EVIDENCE_ONLY,
    "evidence": VALIDATION_EVIDENCE_ONLY,
    "command": VALIDATION_COMMAND_PRIMITIVE,
    "command_primitive": VALIDATION_COMMAND_PRIMITIVE,
    "l4": VALIDATION_L4_CONTROL,
    "control": VALIDATION_L4_CONTROL,
    "l5": VALIDATION_L5_IMPACT,
    "impact": VALIDATION_L5_IMPACT,
    "l2_behavior": VALIDATION_EVIDENCE_ONLY,
    "l2_behaviour": VALIDATION_EVIDENCE_ONLY,
}

# Legal forward transitions.  Terminal statuses accept no forward move; any
# rollback must be an explicit, separately-logged event, never an implicit one.
_FORWARD_TRANSITIONS: Mapping[str, frozenset[str]] = {
    CANDIDATE: frozenset({CONFIRMED, REFUTED, DEGRADED}),
    CONFIRMED: frozenset(),
    REFUTED: frozenset(),
    DEGRADED: frozenset(),
}

# Tolerant status aliases (known spellings -> canonical).  Unknown spellings are
# rejected explicitly by normalize_status, never silently mapped or dropped.
_STATUS_ALIASES: Mapping[str, str] = {
    "accepted": CONFIRMED,
    "supported": CONFIRMED,
    "validated": CONFIRMED,
    "verified": CONFIRMED,
    "confirmed": CONFIRMED,
    "refuted": REFUTED,
    "rejected": REFUTED,
    "degraded": DEGRADED,
    "downgraded": DEGRADED,
    "candidate": CANDIDATE,
}

# Known entity-update fields (for the strict-but-tolerant contract parser).
_KNOWN_FIELDS: frozenset[str] = frozenset({
    "channel_id", "finding_id", "hypothesis_id", "status", "evidence_refs",
    "reason", "level", "category", "target", "validation_depth", "title",
    "channel", "validation_plan", "note", "recommended_next",
})


@dataclass
class Channel:
    channel_id: str
    category: str = ""
    target: str = ""
    status: str = CANDIDATE
    evidence_refs: list[str] = field(default_factory=list)
    degraded_reason: str = ""
    validation_depth: str = VALIDATION_NONE
    required_depth: str = VALIDATION_NONE
    seed_source: str = ""
    attempt_count: int = 0
    last_error: str = ""


@dataclass
class WorkspaceState:
    schema_version: str = "netsec.workspace/1"
    engagement_id: str = ""
    phase: str = "recon"
    coverage_depth: str = "standard"
    budget: dict[str, Any] = field(default_factory=dict)
    seeded_module_ids: list[str] = field(default_factory=list)
    channels: dict[str, Channel] = field(default_factory=dict)
    findings: dict[str, dict[str, Any]] = field(default_factory=dict)
    hypotheses: dict[str, dict[str, Any]] = field(default_factory=dict)
    registration_problems: list[str] = field(default_factory=list)
    evidence: dict[str, dict[str, Any]] = field(default_factory=dict)
    journal: list[dict[str, Any]] = field(default_factory=list)


def normalize_status(value: Any) -> str | None:
    """Map a model-supplied status to the canonical vocabulary, or None."""
    key = str(value or "").strip().lower()
    return _STATUS_ALIASES.get(key)


def normalize_validation_depth(value: Any) -> str | None:
    """Map a model/definitions value to the canonical validation depth."""
    key = str(value or VALIDATION_NONE).strip().lower()
    if key in _VALIDATION_DEPTH_RANK:
        return key
    return _VALIDATION_DEPTH_ALIASES.get(key)


def validate_transition(
    current: str,
    new: str,
    *,
    entity_kind: str,
    evidence_refs: Sequence[str] = (),
    reason: str = "",
) -> tuple[str | None, str | None]:
    """Validate a forward state transition. Returns (canonical_new, error).

    Enforces: unknown statuses are rejected; terminals cannot move forward;
    ``confirmed`` requires at least one evidence_ref; ``refuted``/``degraded``
    require a non-empty reason.
    """
    current = (current or CANDIDATE).strip().lower()
    new = (new or "").strip().lower()
    if current not in _FORWARD_TRANSITIONS:
        return None, f"unknown current status {current!r} for {entity_kind}"
    if new not in _FORWARD_TRANSITIONS:
        return None, f"unknown target status {new!r} for {entity_kind}"
    if new not in _FORWARD_TRANSITIONS[current]:
        return None, (
            f"{entity_kind} is terminal ({current}); re-transition to {new} "
            "requires an explicit rollback event, not a forward transition"
        )
    if new == CONFIRMED and not tuple(evidence_refs):
        return None, f"confirmed {entity_kind} requires at least one evidence_ref"
    if new in (REFUTED, DEGRADED) and not reason.strip():
        return None, f"{new} {entity_kind} requires a non-empty reason"
    return new, None


def apply_channel_transition(
    channel: Channel,
    new: str,
    *,
    evidence_refs: Sequence[str] = (),
    reason: str = "",
    validation_depth: str | None = None,
    category: str | None = None,
    target: str | None = None,
) -> tuple[Channel | None, str | None]:
    """Return the channel after a validated transition, or an error."""
    canonical, error = validate_transition(
        channel.status,
        new,
        entity_kind="channel",
        evidence_refs=evidence_refs,
        reason=reason,
    )
    if error:
        return None, error
    next_depth = channel.validation_depth
    if validation_depth is not None:
        canonical_depth = normalize_validation_depth(validation_depth)
        if canonical_depth is None:
            return None, f"unknown validation_depth {validation_depth!r}"
        next_depth = canonical_depth
    updated = Channel(
        channel_id=channel.channel_id,
        category=category if category is not None else channel.category,
        target=target if target is not None else channel.target,
        status=canonical or channel.status,
        evidence_refs=list(evidence_refs) if evidence_refs else list(channel.evidence_refs),
        degraded_reason=reason if canonical == DEGRADED else channel.degraded_reason,
        validation_depth=next_depth,
        required_depth=channel.required_depth,
        seed_source=channel.seed_source,
        attempt_count=channel.attempt_count,
        last_error=channel.last_error,
    )
    return updated, None


CHANNEL_EVENT_TYPES: frozenset[str] = frozenset({
    "channel.update", "channel.verdict", "channel_update", "channel_verdict",
    "workspace.channel_updated",
})
FINDING_EVENT_TYPES: frozenset[str] = frozenset({
    "finding.promoted", "finding.update", "workspace.finding_promoted",
})
WORKSPACE_LIFECYCLE_EVENT_TYPES: frozenset[str] = frozenset({
    "workspace.turn_recorded",
    "workspace.finalize_requested",
    "workspace.finalize_rejected",
    "workspace.finalized",
})

EVIDENCE_EVENT_TYPES: frozenset[str] = frozenset({
    "workspace.evidence_recorded",
    "evidence.recorded",
})


def apply_event(state: WorkspaceState, event: Mapping[str, Any]) -> WorkspaceState:
    """Apply one journal event to the workspace state (event-sourced write).

    Handles the coverage-relevant event kinds (channel update / finding
    promotion) plus a journal append.  Contract violations and illegal
    transitions are *not* applied to the state (they are reported via the
    parser / transition error and expected to be logged by the caller), so a
    malformed event can never silently corrupt the state.
    """
    event_type = str(event.get("event_type") or event.get("type") or "")
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    journal_entry = {
        "event_type": event_type,
        "at": event.get("at") or event.get("created_at") or "",
    }
    new_state = WorkspaceState(
        schema_version=state.schema_version,
        engagement_id=state.engagement_id,
        phase=state.phase,
        coverage_depth=state.coverage_depth,
        budget=dict(state.budget),
        seeded_module_ids=list(state.seeded_module_ids),
        channels=dict(state.channels),
        findings=dict(state.findings),
        hypotheses=dict(state.hypotheses),
        evidence=dict(state.evidence),
        journal=[*state.journal, journal_entry],
    )

    if event_type in CHANNEL_EVENT_TYPES:
        norm, err = normalize_channel_update(payload)
        if err:
            return new_state
        ch_id = str(norm["id"])
        if ch_id not in new_state.channels and norm["status"] == CANDIDATE:
            new_state.channels[ch_id] = Channel(
                channel_id=ch_id,
                category=norm.get("category") or "",
                target=norm.get("target") or "",
                status=CANDIDATE,
                evidence_refs=norm["evidence_refs"],
                validation_depth=norm.get("validation_depth") or VALIDATION_NONE,
            )
        else:
            channel = new_state.channels.get(ch_id) or Channel(channel_id=ch_id)
            updated, err = apply_channel_transition(
                channel,
                norm["status"],
                evidence_refs=norm["evidence_refs"],
                reason=norm["reason"],
                validation_depth=norm.get("validation_depth"),
                category=norm.get("category"),
                target=norm.get("target"),
            )
            if err:
                return new_state
            new_state.channels[ch_id] = updated
    elif event_type in FINDING_EVENT_TYPES:
        norm, err = normalize_channel_update(payload)
        if err:
            return new_state
        finding_id = str(norm["id"])
        if finding_id:
            new_state.findings[finding_id] = {
                "status": norm["status"],
                "evidence_refs": norm["evidence_refs"],
                "validation_depth": norm.get("validation_depth") or VALIDATION_NONE,
                "title": norm.get("title") or "",
                "category": norm.get("category") or "",
                "target": norm.get("target") or "",
                "level": norm.get("level") or "",
            }
    elif event_type == "workspace.finalized":
        new_state.phase = "finalize"
    elif event_type == "workspace.turn_recorded":
        phase = str(payload.get("next_phase_hint") or "").strip().lower()
        if phase:
            new_state.phase = phase
    elif event_type in EVIDENCE_EVENT_TYPES:
        evidence_id = str(payload.get("evidence_id") or payload.get("envelope_id") or "").strip()
        if evidence_id:
            new_state.evidence[evidence_id] = dict(payload)
    return new_state


def _refs(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        iterable = [value]
    elif isinstance(value, (list, tuple, set)):
        iterable = list(value)
    else:
        iterable = [value]
    out: list[str] = []
    for item in iterable:
        # A ref list may hold ids *or* objects; ``str(object)`` produced channel
        # ids that were Python dict reprs (r19: 25 of 32 channels).
        text = ref_token(item)
        if text and text not in out:
            out.append(text)
    return tuple(out)


#: Every payload key the legacy projection reads, in one place: it is both the list the
#: function below projects and the list ``_carries_legacy_refs`` checks.  A key added to the
#: projection without being added here would make the fold skip events it should apply, so
#: the guard test reads this tuple rather than restating it.
_LEGACY_REF_PAYLOAD_KEYS: tuple[str, ...] = (
    "attack_channels",
    "obligations",
    *CHANNEL_REF_KEYS,
    *SURFACE_REF_KEYS,
    "hypothesis_refs",
    "command_primitive_refs",
    "l4_control_refs",
    "l5_impact_refs",
    "refuted_refs",
    "channel_verdicts",
    "repair_actions",
    "evidence_refs",
)

#: The two keys the projection also reads from ``payload["metadata"]``.
_LEGACY_REF_METADATA_KEYS: tuple[str, ...] = ("refuted_refs", "channel_verdicts")


def _carries_legacy_refs(payload: Mapping[str, Any]) -> bool:
    """Whether this event can change the legacy projection: one dict lookup per key."""

    for key in _LEGACY_REF_PAYLOAD_KEYS:
        if payload.get(key):
            return True
    metadata = payload.get("metadata")
    if isinstance(metadata, Mapping):
        return any(metadata.get(key) for key in _LEGACY_REF_METADATA_KEYS)
    return False


def apply_legacy_event_refs(
    state: WorkspaceState,
    event: Mapping[str, Any],
    *,
    declared: Mapping[str, Mapping[str, str]] | None = None,
) -> WorkspaceState:
    """Project legacy graph state refs into the shared workspace view.

    This is intentionally read-only with respect to execution: it only seeds
    channels/hypotheses/evidence from existing graph refs. It never drives the
    legacy graph and never changes its authoritative state.

    ``declared`` is the run-wide claim-fact map (``build_workspace_state_from_events``
    builds it in one pass over the events).  A channel is usually *opened* in one
    event and *declared* in another -- the tool-loop progress event carries the
    refs while the worker report carries the work-order objects -- so a per-event
    lookup alone would leave the channel `unclassified` and pick the wrong
    required validation depth.

    An event that names no ref cannot change any of this, and that is most of them, so the
    fold hands the *same* state straight back instead of copying it.  It used to
    ``copy.deepcopy`` the whole workspace for every event, and the workspace grows with the
    event count -- a full replay was therefore quadratic.  Measured on 2026-09-21: py-spy
    caught this line (369) holding the GIL while nine graph advances queued behind it, and a
    single report read took 77-120s.  The caller (``workspace_state_engine``) reassigns the
    return value and keeps no alias, so sharing the object is safe.
    """
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    if not _carries_legacy_refs(payload):
        return state
    new_state = copy.deepcopy(state)
    # Categories and targets come from the objects the producer declared, never
    # from the id text (see ``claim_registry``): renaming a claim must not change
    # what it is, because the category picks the required validation depth.
    facts: Mapping[str, Mapping[str, str]] = (
        declared if declared is not None else declared_claim_facts(payload)
    )

    def declared_category(claim_id: str) -> str:
        return str((facts.get(claim_id) or {}).get("category") or UNCLASSIFIED)

    raw_obligations = payload.get("obligations")
    if isinstance(raw_obligations, Mapping):
        obligation_rows = tuple(raw_obligations.items())
    elif isinstance(raw_obligations, (list, tuple)):
        obligation_rows = tuple(
            (
                str(
                    item.get("id")
                    or item.get("obligation_id")
                    or item.get("claim_id")
                    or ""
                ).strip(),
                item,
            )
            for item in raw_obligations
            if isinstance(item, Mapping)
        )
    else:
        obligation_rows = ()
    for raw_claim_id, raw_obligation in obligation_rows:
        if not isinstance(raw_obligation, Mapping):
            continue
        claim_id = str(
            raw_claim_id
            or raw_obligation.get("id")
            or raw_obligation.get("obligation_id")
            or ""
        ).strip()
        if not claim_id:
            continue
        existing = new_state.channels.get(claim_id)
        raw_status = str(raw_obligation.get("status") or CANDIDATE).strip().lower()
        if raw_status in {"accepted", "confirmed", "validated", "verified"}:
            status = CONFIRMED
        elif raw_status in {"refuted", "rejected"}:
            status = REFUTED
        elif raw_status in {"inconclusive", "not_attempted"}:
            # Keep the obligation on the workboard and let the judgement
            # ledger supply the terminal reason.  These are not accepted
            # findings and must not disappear from completion accounting.
            status = DEGRADED
        else:
            status = CANDIDATE
        evidence_refs = list(
            dict.fromkeys(
                (
                    *(existing.evidence_refs if existing is not None else ()),
                    *_refs(
                        raw_obligation.get("evidence_refs")
                        or raw_obligation.get("evidence_ref")
                    ),
                )
            )
        )
        category = str(
            raw_obligation.get("claim_class")
            or raw_obligation.get("class")
            or raw_obligation.get("category")
            or (existing.category if existing is not None else "")
            or declared_category(claim_id)
        ).strip()
        validation_depth = (
            normalize_validation_depth(
                raw_obligation.get("required_depth")
                or raw_obligation.get("validation_depth")
            )
            or (existing.validation_depth if existing is not None else VALIDATION_NONE)
        )
        new_state.channels[claim_id] = Channel(
            channel_id=claim_id,
            category=category,
            target=str(
                raw_obligation.get("target")
                or (existing.target if existing is not None else "")
            ).strip(),
            status=status,
            evidence_refs=evidence_refs,
            degraded_reason=str(
                raw_obligation.get("reason")
                or (existing.degraded_reason if existing is not None else "")
            ).strip(),
            validation_depth=validation_depth,
            seed_source=(
                existing.seed_source
                if existing is not None and existing.seed_source
                else "host_obligations"
            ),
            attempt_count=existing.attempt_count if existing is not None else 0,
            last_error=existing.last_error if existing is not None else "",
        )

    for item in payload.get("attack_channels") or ():
        if not isinstance(item, Mapping):
            continue
        channel_id = str(item.get("channel_id") or item.get("finding_id") or item.get("id") or "").strip()
        if not channel_id:
            continue
        target = str(item.get("url") or item.get("target") or "").strip()
        category = str(item.get("category") or declared_category(channel_id)).strip()
        new_state.channels.setdefault(
            channel_id,
            Channel(
                channel_id=channel_id,
                category=category,
                target=target,
                status=CANDIDATE,
                validation_depth=VALIDATION_NONE,
                seed_source="attack_channels",
            ),
        )

    for key in CHANNEL_REF_KEYS:
        for ref in _refs(payload.get(key)):
            new_state.channels.setdefault(
                ref,
                Channel(
                    channel_id=ref,
                    category=declared_category(ref),
                    target=str((facts.get(ref) or {}).get("target") or ""),
                    status=CANDIDATE,
                    validation_depth=VALIDATION_NONE,
                    seed_source=key,
                ),
            )

    for key in SURFACE_REF_KEYS:
        for ref in _refs(payload.get(key)):
            channel = new_state.channels.get(ref)
            if channel is None:
                new_state.channels[ref] = Channel(
                    channel_id=ref,
                    category=declared_category(ref),
                    target=str((facts.get(ref) or {}).get("target") or ""),
                    status=CANDIDATE,
                    validation_depth=VALIDATION_EVIDENCE_ONLY,
                    seed_source=key,
                )
            elif channel.validation_depth == VALIDATION_NONE:
                channel.validation_depth = VALIDATION_EVIDENCE_ONLY

    for ref in _refs(payload.get("hypothesis_refs")):
        new_state.hypotheses.setdefault(
            ref,
            {
                "hypothesis_id": ref,
                "status": CANDIDATE,
                "category": declared_category(ref),
                "evidence_refs": [],
            },
        )

    depth_map = {
        "command_primitive_refs": VALIDATION_COMMAND_PRIMITIVE,
        "l4_control_refs": VALIDATION_L4_CONTROL,
        "l5_impact_refs": VALIDATION_L5_IMPACT,
    }
    for key, depth in depth_map.items():
        for ref in _refs(payload.get(key)):
            channel = new_state.channels.get(ref) or Channel(
                channel_id=ref,
                category=declared_category(ref),
            )
            new_state.channels[ref] = Channel(
                channel_id=channel.channel_id,
                category=channel.category or declared_category(ref),
                target=channel.target,
                status=CONFIRMED,
                evidence_refs=list(channel.evidence_refs),
                validation_depth=depth,
                seed_source=channel.seed_source or key,
                attempt_count=channel.attempt_count,
                last_error=channel.last_error,
            )

    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    refuted_refs = tuple(
        _refs(payload.get("refuted_refs")) + _refs(metadata.get("refuted_refs"))
    )
    for ref in refuted_refs:
        channel = new_state.channels.get(ref)
        if channel is None or not channel.evidence_refs:
            continue
        new_state.channels[ref] = Channel(
            channel_id=channel.channel_id if channel is not None else ref,
            category=(channel.category if channel is not None else "") or declared_category(ref),
            target=channel.target if channel is not None else "",
            status=REFUTED,
            evidence_refs=list(channel.evidence_refs) if channel is not None else [],
            validation_depth=VALIDATION_NONE,
            seed_source=(channel.seed_source if channel is not None else "") or "refuted_refs",
            attempt_count=channel.attempt_count if channel is not None else 0,
            last_error=channel.last_error if channel is not None else "",
        )

    # Evidence-bound refutations (rich channel_verdicts) also mark a channel
    # REFUTED, consistent with B5's verdict-quality enforcement. Bare
    # refuted_refs above is the legacy shorthand; channel_verdicts is the
    # authoritative evidence-bound signal.
    channel_verdicts = tuple(
        item
        for source in (payload.get("channel_verdicts"), metadata.get("channel_verdicts"))
        if isinstance(source, (list, tuple))
        for item in source
        if isinstance(item, Mapping)
    )
    for verdict in channel_verdicts:
        if str(verdict.get("verdict") or verdict.get("status") or "").strip().lower() != "refuted":
            continue
        verdict_evidence = tuple(
            _refs(verdict.get("evidence_ref")) + _refs(verdict.get("evidence_refs"))
        )
        attempted_alternatives = tuple(_refs(verdict.get("attempted_alternatives")))
        if not verdict_evidence and not attempted_alternatives:
            continue
        cid = str(
            verdict.get("channel_finding_id")
            or verdict.get("channel_id")
            or verdict.get("finding_id")
            or ""
        ).strip().lower()
        if not cid:
            continue
        channel = new_state.channels.get(cid)
        if channel is not None and channel.status in TERMINAL_STATUSES:
            continue
        new_state.channels[cid] = Channel(
            channel_id=channel.channel_id if channel is not None else cid,
            category=(channel.category if channel is not None else "") or declared_category(cid),
            target=channel.target if channel is not None else "",
            status=REFUTED,
            evidence_refs=list(channel.evidence_refs) if channel is not None else [],
            validation_depth=VALIDATION_NONE,
            seed_source=(channel.seed_source if channel is not None else "") or "channel_verdicts",
            attempt_count=channel.attempt_count if channel is not None else 0,
            last_error=channel.last_error if channel is not None else "",
        )

    for action in _refs(payload.get("repair_actions")):
        lowered = str(action).lower()
        if not (
            lowered.startswith("downgrade_to_evidence_only:")
            or lowered.startswith("skip_l4_control:")
            or lowered.startswith("skip_l5_impact:")
        ):
            continue
        rest = str(action).split(":", 1)[1] if ":" in str(action) else ""
        channel_id = rest.split(":", 1)[0].strip() if rest else ""
        reason = ""
        if ":reason=" in rest:
            reason = rest.split(":reason=", 1)[1].strip()
        if not channel_id:
            continue
        channel = new_state.channels.get(channel_id)
        new_state.channels[channel_id] = Channel(
            channel_id=channel.channel_id if channel is not None else channel_id,
            category=(channel.category if channel is not None else "") or declared_category(channel_id),
            target=channel.target if channel is not None else "",
            status=DEGRADED,
            evidence_refs=list(channel.evidence_refs) if channel is not None else [],
            degraded_reason=reason or (channel.degraded_reason if channel is not None else ""),
            validation_depth=VALIDATION_EVIDENCE_ONLY,
            seed_source=(channel.seed_source if channel is not None else "") or "downgrade",
            attempt_count=channel.attempt_count if channel is not None else 0,
            last_error=channel.last_error if channel is not None else "",
        )

    for ref in _refs(payload.get("evidence_refs")):
        new_state.evidence.setdefault(ref, {"evidence_id": ref})

    return new_state


def check_completion(channels: Mapping[str, Channel]) -> tuple[bool, list[str]]:
    """Completion invariant: every seeded channel must reach a terminal status.

    Returns ``(ready, unadjudicated_channel_ids)``.
    """
    unadjudicated = [
        c.channel_id for c in channels.values() if c.status not in TERMINAL_STATUSES
    ]
    return (not unadjudicated, unadjudicated)


def _entity_id(raw: Mapping[str, Any]) -> str:
    return str(
        raw.get("channel_id") or raw.get("finding_id") or raw.get("hypothesis_id") or ""
    ).strip()


def normalize_evidence_ref_ids(values: Any) -> tuple[str, ...]:
    """Normalize an evidence list into plain evidence ids.

    One shared rule for every producer: the model may hand back evidence
    **objects** (the shape it receives) or plain ids, and both must end up as
    ids.  Storing ``str(object)`` used to produce
    ``"{'schema_version': ..., 'evidence_id': 'ev_tool_...'}"``, which can never
    match a real evidence id -- that is why a run with readback proof reported
    ``confirmed_without_evidence_ref`` for its confirmed channels and counted
    zero accepted evidence.
    """

    normalized: list[str] = []
    for item in values or ():
        if isinstance(item, Mapping):
            candidate = str(item.get("evidence_id") or item.get("id") or "").strip()
        else:
            candidate = str(item or "").strip()
        if not candidate or candidate.startswith("{"):
            continue
        normalized.append(candidate)
    return tuple(dict.fromkeys(normalized))


def normalize_channel_update(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Strict-but-tolerant contract parser for a single channel update.

    Accepts a flat dict or a wrapped ``{"channel_updates": [ ... ]}`` list of
    exactly one element.  Known alias spellings are normalized; unknown fields
    and unknown statuses are reported explicitly (never silently dropped).
    Returns ``(normalized_update, error)``.
    """
    if isinstance(raw, dict):
        if "channel_updates" in raw:
            inner = raw["channel_updates"]
            if isinstance(inner, list):
                if len(inner) != 1:
                    return None, "channel_updates must contain exactly one update"
                item = inner[0]
            else:
                item = inner
        else:
            item = raw
    elif isinstance(raw, (list, tuple)) and len(raw) == 1:
        item = raw[0]
    else:
        return None, "channel update must be a dict or a one-element channel_updates list"
    if not isinstance(item, dict):
        return None, "channel update item must be a dict"

    unknown = [k for k in item if k not in _KNOWN_FIELDS]
    if unknown:
        return None, "unknown field(s): " + ", ".join(sorted(unknown)[:8])

    entity_id = _entity_id(item)
    if not entity_id:
        return None, "channel update is missing channel_id/finding_id"

    status = normalize_status(item.get("status"))
    if not status:
        return None, f"unknown status {item.get('status')!r}"

    normalized: dict[str, Any] = {"id": entity_id, "status": status}
    if item.get("title") is not None:
        normalized["title"] = str(item.get("title") or "").strip()
    if item.get("category") is not None:
        normalized["category"] = str(item.get("category") or "").strip()
    if item.get("target") is not None:
        normalized["target"] = str(item.get("target") or "").strip()
    if item.get("level") is not None:
        normalized["level"] = str(item.get("level") or "").strip()
    normalized["evidence_refs"] = [
        str(r) for r in normalize_evidence_ref_ids(item.get("evidence_refs"))
    ]
    normalized["reason"] = str(item.get("reason") or "").strip()
    if item.get("validation_depth") is not None:
        validation_depth = normalize_validation_depth(item.get("validation_depth"))
        if validation_depth is None:
            return None, f"unknown validation_depth {item.get('validation_depth')!r}"
        normalized["validation_depth"] = validation_depth
    return normalized, None
