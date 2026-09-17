"""Data-driven Host state machine engine (V2-C-2 / C-2b).

Pure functions only.  They consume the declarative definitions from
``configs/host-state-machine.yaml`` and a WorkspaceState snapshot, and return
the constrained decision space (state snapshot / legal next phases /
unadjudicated channels) or apply a model turn.

This module does not touch the runtime or the legacy fixed-node graph yet.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .workspace_state import (
    CANDIDATE,
    CONFIRMED,
    DEGRADED,
    REFUTED,
    VALIDATION_EVIDENCE_ONLY,
    VALIDATION_NONE,
    _VALIDATION_DEPTH_RANK,
    Channel,
    WorkspaceState,
    apply_event,
    apply_legacy_event_refs,
    normalize_channel_update,
    apply_channel_transition,
)
from .host_phase_policy import legal_phase_transitions_for
from .claim_registry import UNCLASSIFIED, declared_claim_facts, is_registration_source
from .evidence_promotion import (
    judgements_to_workspace_effects,
    tool_envelope_to_evidence_fact,
)

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DEFINITIONS_PATH = _PROJECT_ROOT / "configs" / "host-state-machine.yaml"


@dataclass
class StateSnapshot:
    engagement_id: str = ""
    phase: str = "recon"
    legal_next_phases: tuple[str, ...] = ()
    unadjudicated_channels: tuple[dict[str, Any], ...] = ()
    budget: dict[str, Any] = field(default_factory=dict)


def load_definitions(path: str | Path = DEFAULT_DEFINITIONS_PATH) -> dict[str, Any]:
    import yaml  # noqa: PLC0415 - local import keeps module light

    raw = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError("host state machine definitions must be a YAML mapping")
    return data


def legal_next_phases(definitions: Mapping[str, Any], phase: str) -> tuple[str, ...]:
    code_owned = legal_phase_transitions_for(phase)
    if code_owned:
        return code_owned
    transitions = definitions.get("legal_phase_transitions") or {}
    return tuple(str(item) for item in (transitions.get(phase) or ()))


DETERMINISTIC_CHANNEL_SOURCES = frozenset(
    {
        "stage1_handoff",
        "observed_surface",
        "module_index_enum",
        "module_index_href",
        "attack_channels",
        "web_existence_refs",
        "web_access_refs",
    }
)
MODEL_CHANNEL_SOURCES = frozenset(
    {
        "l2_work_order",
        "l3_candidate",
        "model_registered",
        "candidate_finding_refs",
        "work_order_refs",
        "poc_strategy_refs",
    }
)


def channel_source_kind(channel: Mapping[str, Any]) -> str:
    """Classify a channel's registration source into two layers (V2-D A0).

    Deterministic channels come from enumerable sources (Stage 1 handoff,
    observed surface, module-index enumeration); model-registered channels are
    authored by the model (work orders, L3 candidates). A non-empty unknown
    source defaults to model-registered so an unlabeled channel is never
    silently treated as deterministic.
    """
    source = str(
        channel.get("source")
        or channel.get("channel_source")
        or channel.get("seed_source")
        or ""
    ).strip().lower()
    if source in DETERMINISTIC_CHANNEL_SOURCES:
        return "deterministic"
    # Any other source, including an empty/unlabeled source, is treated as
    # model-registered so an unlabeled channel can never silently bypass the
    # A0 phantom-channel check. Deterministic sources must be explicit.
    return "model_registered"


def channel_registration_problems(channels: Any) -> tuple[str, ...]:
    """A0: a model-registered channel must cite an observation or a plan.

    A phantom channel (the model registers an injectable param/upload/redirect
    with neither a bound observation evidence ref nor a validation strategy)
    inflates coverage and must be rejected. Deterministic channels are exempt
    because they are produced by deterministic enumeration.
    """
    problems: list[str] = []
    for ch in channels if isinstance(channels, (list, tuple)) else ():
        if not isinstance(ch, Mapping):
            continue
        if channel_source_kind(ch) != "model_registered":
            continue
        fid = str(ch.get("finding_id") or ch.get("channel_id") or ch.get("title") or ch.get("url") or "").strip()
        if fid:
            # A channel carrying an id/title/url is a registered observation or
            # hypothesis (the id is itself the registration ref); it is not a
            # phantom. Evidence/strategy is validated later at verdict time.
            continue
        problems.append("model_channel_without_identity")
    return tuple(dict.fromkeys(problems))


# Routing primitives live in the agent-framework (single source of truth for
# the graph routing contract). Re-exported here for the control-plane callers.
from netsec_agent_framework.graph_semantics import (  # noqa: E402
    resolve_model_route,  # noqa: F401 - re-exported
    validate_model_next,  # noqa: F401 - re-exported
)


def required_depth_for(
    definitions: Mapping[str, Any],
    coverage_depth: str,
    category: str,
) -> str:
    coverage = definitions.get("coverage_depths") or {}
    profile = coverage.get(coverage_depth) or coverage.get(
        definitions.get("default_coverage_depth") or "standard"
    ) or {}
    if not isinstance(profile, dict):
        return profile or VALIDATION_NONE
    return str(profile.get(category) or profile.get("default") or VALIDATION_NONE)


def class_is_known(category: Any) -> bool:
    """True when the channel actually declared a vulnerability class.

    "Nobody declared a class" is a classification gap, not a statement about how
    deeply it must be validated.  The completion gate and the terminal-state
    reading both have to read it the same way.
    """

    text = str(category or "").strip()
    return bool(text) and text.lower() != UNCLASSIFIED


def unclassified_depth_floor(
    definitions: Mapping[str, Any],
    coverage_depth: str,
) -> str:
    """The depth demanded of a channel whose class nobody declared.

    Review 02 §4.2: an unknown class is judged by the *generic* standard -- the
    model states the threshold that would decide it and the meta-rules check it
    -- so the floor here is "evidence only", never the profile's ``default``.
    Publishing the default made "we do not know what this is" the strictest
    requirement in the table (r12/r13: every registered channel sat at
    ``required_depth=l4_control`` and nothing could ever close).

    The shipped profiles name ``unclassified`` explicitly.  A profile that does
    not still gets ``evidence_only`` rather than the default, so the property
    holds for every config instead of only the one we happen to ship.
    """

    coverage = definitions.get("coverage_depths") or {}
    profile = (
        coverage.get(coverage_depth)
        or coverage.get(definitions.get("default_coverage_depth") or "standard")
        or {}
    )
    if isinstance(profile, Mapping):
        explicit = str(profile.get(UNCLASSIFIED) or "").strip()
        if explicit:
            return explicit
    return VALIDATION_EVIDENCE_ONLY


def _channel_required_depth(
    definitions: Mapping[str, Any],
    coverage_depth: str,
    channel: Channel,
) -> str:
    """The depth a channel owes: its declared class, else the generic floor."""

    if channel.required_depth and channel.required_depth != VALIDATION_NONE:
        return channel.required_depth
    if class_is_known(channel.category):
        return required_depth_for(definitions, coverage_depth, channel.category)
    return unclassified_depth_floor(definitions, coverage_depth)


def _channel_ready(channel: Channel, required_depth: str) -> bool:
    # Refuted/degraded are terminal only when they are evidence-backed; otherwise
    # an unverified negative can be used to close coverage without probing.
    if channel.status in (REFUTED, DEGRADED):
        return bool(channel.evidence_refs or (channel.status == DEGRADED and channel.degraded_reason))
    if channel.status != CONFIRMED:
        return False
    # A confirmation has to point at the evidence it rests on.  The ledger path
    # already guarantees this (acceptance requires a target-bound ref); requiring
    # it here too keeps the legacy bookkeeping path from closing a run on a bare
    # ``status: confirmed``, which is what the terminal-state reading has always
    # refused ("confirmed_without_evidence_ref").
    if not channel.evidence_refs:
        return False
    current_rank = _VALIDATION_DEPTH_RANK.get(channel.validation_depth, 0)
    required_rank = _VALIDATION_DEPTH_RANK.get(required_depth, 0)
    return current_rank >= required_rank


def check_completion(
    state: WorkspaceState,
    definitions: Mapping[str, Any],
    *,
    ledger: Any = None,
) -> tuple[bool, tuple[dict[str, Any], ...]]:
    """Return (ready, blockers), judged by the verdict and what it is missing.

    The judgement ledger is the authority: a channel whose claim the ledger
    accepted with a target-bound finding is closed.  Everything else becomes a
    blocker that names *what is missing* -- never how deep some table thinks it
    ought to be.  Why: a class -> depth table made "we could not classify this"
    the strictest requirement there is, and it measured bookkeeping instead of
    evidence, so a run either never closed or closed with nothing proven.
    """

    blockers: list[dict[str, Any]] = []
    if not state.channels:
        # Nothing was opened: that is an enumeration gap, not a depth demand.
        blockers.append(
            {
                "channel_id": "coverage_empty",
                "status": "candidate",
                "reason": "no_channels_opened",
                "missing": ["enumeration"],
            }
        )
    for channel in state.channels.values():
        record = _ledger_record_for_channel(ledger, channel)
        if record is not None and (
            record.accepted_finding or _is_ledger_refutation(record)
        ):
            continue
        blocker: dict[str, Any] = {
            "channel_id": channel.channel_id,
            "category": channel.category,
            "target": channel.target,
            "status": channel.status,
            "reason": "",
            "missing": [],
        }
        if record is None:
            # No verdict at all: the channel is a blind spot, and says so.
            blocker["reason"] = "no_verdict"
            blocker["missing"] = ["verdict"]
        elif record.accepted:
            # A confirmed *observation* ("the target is reachable") is a fact,
            # not a finding: the channel is still open, with its gap named.
            blocker["status"] = record.status
            blocker["reason"] = "ledger_observation_only"
            blocker["missing"] = list(record.missing)
        else:
            blocker["status"] = record.status
            blocker["reason"] = f"ledger_{record.status}"
            blocker["missing"] = list(record.missing)
        blockers.append(blocker)
    return (not blockers, tuple(blockers))


def _is_ledger_refutation(record: Any) -> bool:
    """A refuted claim with evidence closes its channel (a verdict, not a depth).

    Only with evidence: "we tried and did not reproduce it" is ``inconclusive``
    in the ledger, and an evidence-less refutation cannot close anything.
    """

    return str(getattr(record, "status", "") or "") == "refuted" and bool(
        getattr(record, "evidence_refs", ()) or ()
    )


CONFIRMED_TERMINAL = "confirmed"
REFUTED_TERMINAL = "refuted"
UNRESOLVED_TERMINAL = "unresolved"


def channel_terminal_states(
    state: WorkspaceState,
    definitions: Mapping[str, Any],
    *,
    ledger: Any = None,
) -> dict[str, Any]:
    """P2 invariant: every opened validation channel must land on a terminal state.

    The recorded acceptance run left 32 candidate channels against 11 evidence
    refs, so "how many channels never reached a verdict" was not expressible at
    all.  Each channel now resolves to exactly one of:

      * ``confirmed``  - validated to the required depth AND carrying a
        target-bound evidence ref;
      * ``refuted``    - a bounded attempt refuted it (with its reason);
      * ``unresolved`` - everything else, WITH the concrete reason it is not
        terminal (missing depth, missing evidence, still candidate, ...).

    ``missing_terminal_state_count`` is therefore zero by construction; it is
    reported explicitly so a future regression that drops a channel from the
    projection becomes visible instead of silently shrinking the denominator.
    """

    coverage_depth = state.coverage_depth or str(
        definitions.get("default_coverage_depth") or "standard"
    )
    rows: list[dict[str, Any]] = []
    ledger_judged = 0
    registered_unjudged = 0
    class_gap = 0
    for channel in state.channels.values():
        # A channel whose class nobody declared is a *classification* gap, not a
        # demand for a control pair.  Publishing the profile default here made
        # "class unknown" the strictest requirement there is (r12/r13: every
        # registered channel required l4_control while no web-led lane can ever
        # produce a control pair, so nothing could close).  The floor is
        # therefore "evidence only" (review 02 §4.2: the generic standard), and
        # the gap is *counted* below instead of being turned into a stricter
        # requirement -- a missing label must never be what loses a finding.
        class_known = class_is_known(channel.category)
        required = _channel_required_depth(definitions, coverage_depth, channel)
        if not class_known:
            class_gap += 1
        evidence_refs = [str(ref) for ref in (channel.evidence_refs or []) if str(ref).strip()]
        reason = ""
        terminal = UNRESOLVED_TERMINAL
        if channel.status == CONFIRMED:
            if not evidence_refs:
                reason = "confirmed_without_evidence_ref"
            elif _validation_depth_rank(channel.validation_depth) < _validation_depth_rank(required):
                reason = (
                    f"validation_depth {channel.validation_depth or VALIDATION_NONE} "
                    f"below required {required or VALIDATION_NONE}"
                )
            else:
                terminal = CONFIRMED_TERMINAL
                if not class_known:
                    # Confirmed on the generic standard: the evidence decided it,
                    # the missing label stays visible as a gap.
                    reason = "class_unknown_generic_standard"
        elif channel.status == REFUTED:
            if evidence_refs:
                terminal = REFUTED_TERMINAL
            else:
                reason = "refuted_without_evidence_ref"
        elif channel.status == DEGRADED:
            reason = channel.degraded_reason or "degraded_without_reason"
        else:
            reason = f"channel_status {channel.status or CANDIDATE} is not a verdict"
            if _validation_depth_rank(channel.validation_depth) < _validation_depth_rank(required):
                reason += (
                    f"; validation_depth {channel.validation_depth or VALIDATION_NONE} "
                    f"below required {required or VALIDATION_NONE}"
                )
        rows.append(
            {
                "channel_id": channel.channel_id,
                "category": channel.category,
                "target": channel.target,
                "status": channel.status,
                "validation_depth": channel.validation_depth,
                "required_depth": required,
                "terminal_state": terminal,
                "terminal_reason": reason,
                "verdict_source": "legacy",
                "ledger_status": "",
                "ledger_missing": [],
                # A channel with no ledger record is a blind spot: nothing has
                # judged it, so its unresolved state is bookkeeping, not a
                # verdict.  Counted so the gap is visible instead of silent.
                "ledger_record_missing": True,
                "evidence_ref": evidence_refs[0] if evidence_refs else "",
                "evidence_ref_count": len(evidence_refs),
                "attempt_count": channel.attempt_count,
                "last_error": channel.last_error,
            }
        )
        # The ledger decides when it has a record for this channel: confirmation
        # means "the platform accepted this claim's evidence", not "the channel
        # object says CONFIRMED" (design review 01, decision 5).
        record = _ledger_record_for_channel(ledger, channel)
        if record is not None:
            row = rows[-1]
            row["ledger_record_missing"] = False
            row["ledger_status"] = record.status
            row["ledger_missing"] = list(record.missing)
            # F70: the ledger is the source that knows the binding.  The channel
            # registry may hold neither a target nor a ref while the record
            # derived them (F36② / declared-target transfer), and a projection
            # that keeps printing "" would make the ledger look unbound when it
            # is not -- one fact, one source.
            if not str(row.get("target") or "").strip() and str(record.target or "").strip():
                row["target"] = record.target
            if not str(row.get("evidence_ref") or "").strip() and record.evidence_refs:
                row["evidence_ref"] = str(record.evidence_refs[0])
                row["evidence_ref_count"] = len(record.evidence_refs)
            if is_registration_source(record.source):
                # The orchestrator opened this channel; no judge has touched it.
                # It still gets a terminal row -- "opened and never adjudicated"
                # is a result, and the ledger is where it is recorded -- but it
                # is not counted as a judged channel, because nothing decided it.
                registered_unjudged += 1
                row["verdict_source"] = "registration"
                row["terminal_state"] = UNRESOLVED_TERMINAL
                missing = ", ".join(str(item) for item in (record.missing or ()))
                row["terminal_reason"] = (
                    f"registered_unjudged{': ' + missing if missing else ''}"
                )
            else:
                ledger_judged += 1
                row["verdict_source"] = "ledger"
                if record.accepted_finding:
                    row["terminal_state"] = CONFIRMED_TERMINAL
                    row["terminal_reason"] = ""
                elif record.accepted and record.accepted_finding_gap:
                    # F70: the judge said "accepted" but the claim cannot be
                    # pointed at or re-opened.  Say exactly which half is
                    # missing instead of filing it as an observation.
                    row["terminal_state"] = UNRESOLVED_TERMINAL
                    row["terminal_reason"] = record.accepted_finding_gap
                elif record.accepted:
                    # A confirmed *observation* ("the target is reachable") does not
                    # close an attack channel: channels are class-level claims.
                    row["terminal_state"] = UNRESOLVED_TERMINAL
                    row["terminal_reason"] = "ledger_observation_only"
                elif record.status == "refuted":
                    row["terminal_state"] = REFUTED_TERMINAL
                    row["terminal_reason"] = record.reason or "ledger_refuted"
                else:
                    row["terminal_state"] = UNRESOLVED_TERMINAL
                    reason = f"ledger_{record.status}"
                    if record.reason:
                        reason = f"{reason}: {record.reason[:300]}"
                    row["terminal_reason"] = reason
    rows.sort(key=lambda row: (row["terminal_state"], row["channel_id"]))
    missing = [row["channel_id"] for row in rows if not row["terminal_state"]]
    without_evidence = [
        row["channel_id"]
        for row in rows
        if row["terminal_state"] in {CONFIRMED_TERMINAL, REFUTED_TERMINAL}
        and not row["evidence_ref"]
    ]
    return {
        "channels": rows,
        "channel_count": len(rows),
        "confirmed": sum(1 for row in rows if row["terminal_state"] == CONFIRMED_TERMINAL),
        "refuted": sum(1 for row in rows if row["terminal_state"] == REFUTED_TERMINAL),
        "unresolved": sum(1 for row in rows if row["terminal_state"] == UNRESOLVED_TERMINAL),
        "ledger_judged_channel_count": ledger_judged,
        "channels_registered_unjudged": registered_unjudged,
        # The classification gap, counted where the verdicts are read: a channel
        # that reached a terminal state on the generic standard is still a gap
        # worth fixing, and the number is what keeps it from being silent.
        "channels_without_class": class_gap,
        # A channel with no ledger record at all is the residual blind spot; it
        # should be 0 now that every opening registers itself.
        "legacy_channel_verdict_count": sum(
            1 for row in rows if row.get("ledger_record_missing")
        ),
        "channels_without_ledger_record": sum(
            1 for row in rows if row.get("ledger_record_missing")
        ),
        "missing_terminal_state_count": len(missing),
        "missing_terminal_state": missing,
        "terminal_without_evidence": without_evidence,
        "coverage_depth": coverage_depth,
    }


def _validation_depth_rank(value: Any) -> int:
    return _VALIDATION_DEPTH_RANK.get(str(value or VALIDATION_NONE).strip().lower(), 0)


def _ledger_record_for_channel(ledger: Any, channel: Channel) -> Any:
    """Look the channel up in the judgement ledger (claim id first, then by
    any evidence reference the channel cites)."""

    if ledger is None:
        return None
    by_claim = getattr(ledger, "record_for_claim", None)
    if callable(by_claim):
        record = by_claim(channel.channel_id)
        if record is not None:
            return record
    by_evidence = getattr(ledger, "record_for_evidence", None)
    if callable(by_evidence):
        for ref in channel.evidence_refs or ():
            record = by_evidence(str(ref))
            if record is not None:
                return record
    return None


def evaluate_state(
    state: WorkspaceState,
    definitions: Mapping[str, Any],
    *,
    ledger: Any = None,
) -> StateSnapshot:
    phase = state.phase or "recon"
    _, blockers = check_completion(state, definitions, ledger=ledger)
    return StateSnapshot(
        engagement_id=state.engagement_id,
        phase=phase,
        legal_next_phases=legal_next_phases(definitions, phase),
        unadjudicated_channels=blockers,
        budget=dict(state.budget or {}),
    )


def _copy_state(state: WorkspaceState) -> WorkspaceState:
    return copy.deepcopy(state)


def apply_model_turn(
    state: WorkspaceState,
    turn: Mapping[str, Any],
    definitions: Mapping[str, Any],
) -> tuple[WorkspaceState, tuple[str, ...], tuple[dict[str, Any], ...]]:
    """Apply one structured model turn to a copy of the workspace state.

    Returns ``(new_state, errors, journal_entries)``.  The input state is never
    mutated.  Unknown/illegal updates are reported as errors and not applied.
    """
    new_state = _copy_state(state)
    errors: list[str] = []
    journal: list[dict[str, Any]] = []

    decision = str(turn.get("decision") or "continue").strip().lower()
    if decision not in {"continue", "request_gate", "finalize"}:
        if "finalize" in decision or "complete" in decision:
            decision = "finalize"
        elif "gate" in decision or "approval" in decision:
            decision = "request_gate"
        else:
            decision = "continue"

    for update in turn.get("channel_updates") or ():
        normalized, error = normalize_channel_update(update)
        if error:
            errors.append(f"channel update rejected: {error}")
            continue
        channel_id = str(normalized["id"])
        channel = new_state.channels.get(channel_id) or Channel(channel_id=channel_id)
        updated, error = apply_channel_transition(
            channel,
            normalized["status"],
            evidence_refs=normalized["evidence_refs"],
            reason=normalized["reason"],
            validation_depth=normalized.get("validation_depth"),
            category=normalized.get("category"),
            target=normalized.get("target"),
        )
        if error:
            errors.append(f"channel {channel_id!r} transition rejected: {error}")
            continue
        new_state.channels[channel_id] = updated
        journal.append(
            {
                "entity_kind": "channel",
                "entity_id": channel_id,
                "status": updated.status,
                "validation_depth": updated.validation_depth,
                "evidence_refs": normalized["evidence_refs"],
                "reason": normalized["reason"],
                "title": normalized.get("title") or "",
                "category": updated.category,
                "target": updated.target,
                "level": normalized.get("level") or "",
            }
        )

    for update in turn.get("finding_updates") or ():
        normalized, error = normalize_channel_update(update)
        if error:
            errors.append(f"finding update rejected: {error}")
            continue
        finding_id = str(normalized["id"])
        if not finding_id:
            errors.append("finding update is missing finding_id")
            continue
        status = normalized["status"]
        if status not in (CONFIRMED, REFUTED, DEGRADED, CANDIDATE):
            errors.append(f"finding {finding_id!r} has unknown status {status!r}")
            continue
        new_state.findings[finding_id] = {
            "status": status,
            "evidence_refs": normalized["evidence_refs"],
            "validation_depth": normalized.get("validation_depth") or VALIDATION_NONE,
            "title": normalized.get("title") or "",
            "category": normalized.get("category") or "",
            "target": normalized.get("target") or "",
            "level": normalized.get("level") or "",
        }
        journal.append(
            {
                "entity_kind": "finding",
                "entity_id": finding_id,
                "status": status,
                "validation_depth": normalized.get("validation_depth") or VALIDATION_NONE,
                "evidence_refs": normalized["evidence_refs"],
                "title": normalized.get("title") or "",
                "category": normalized.get("category") or "",
                "target": normalized.get("target") or "",
                "level": normalized.get("level") or "",
            }
        )

    next_phase = str(turn.get("next_phase_hint") or "").strip().lower()
    if next_phase and next_phase in legal_next_phases(definitions, new_state.phase):
        new_state.phase = next_phase

    return new_state, tuple(errors), tuple(journal)


def _event_payload(event: Mapping[str, Any]) -> dict[str, Any]:
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    return payload


def _event_metadata(event: Mapping[str, Any]) -> dict[str, Any]:
    metadata = _event_payload(event).get("metadata")
    return metadata if isinstance(metadata, dict) else {}


def _iter_event_value_lists(
    event: Mapping[str, Any],
    keys: Sequence[str],
) -> list[Any]:
    """Yield list items found under ``payload`` and ``payload.metadata``."""
    containers = (_event_payload(event), _event_metadata(event))
    items: list[Any] = []
    for container in containers:
        for key in keys:
            value = container.get(key)
            if isinstance(value, list):
                items.extend(value)
    return items


def _tool_envelope_mappings(event: Mapping[str, Any]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    rows: list[dict[str, Any]] = []
    for candidate in _iter_event_value_lists(event, ("tool_result_envelopes",)):
        if not isinstance(candidate, Mapping):
            continue
        envelope_id = str(candidate.get("envelope_id") or candidate.get("evidence_id") or "").strip()
        if not envelope_id or envelope_id in seen:
            continue
        seen.add(envelope_id)
        rows.append(dict(candidate))
    return rows


def _evidence_judgement_mappings(event: Mapping[str, Any]) -> list[dict[str, Any]]:
    keys = (
        "evidence_judgements",
        "evidence_judgments",
        "model_evidence_judgements",
        "model_evidence_judgments",
        "judgements",
    )
    rows: list[dict[str, Any]] = []
    for candidate in _iter_event_value_lists(event, keys):
        if isinstance(candidate, Mapping):
            rows.append(dict(candidate))
    return rows


def build_workspace_state_from_events(
    engagement_id: str,
    events: Sequence[Mapping[str, Any]],
) -> WorkspaceState:
    """Fold legacy/workspace events into a shared WorkspaceState snapshot.

    This is the V2-C-3 projection path: legacy graph refs seed channels and
    validation depth, tool-result envelopes become compact evidence facts, and
    legacy Evidence Judge verdicts become read-only judgement projections on
    the same evidence facts. It does not create a second evidence store and it
    does not replace the authoritative LangGraph checkpoint.
    """
    state = WorkspaceState(engagement_id=engagement_id)
    registration_problems: list[str] = []
    # One pass to collect every claim fact the run declared.  A channel is
    # typically opened by one event (the ref) and described by another (the
    # object that carries its class), so the map has to span the whole run
    # before the fold starts -- otherwise the channel is seeded `unclassified`
    # and the required validation depth is looked up for the wrong class.
    declared_claims: dict[str, dict[str, str]] = {}
    for event in events:
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        for claim_id, facts in declared_claim_facts(payload).items():
            declared_claims.setdefault(claim_id, {}).update(facts)
    for event in events:
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        raw_channels = payload.get("attack_channels")
        if isinstance(raw_channels, (list, tuple)):
            for raw_channel in raw_channels:
                if isinstance(raw_channel, Mapping):
                    registration_problems.extend(channel_registration_problems([raw_channel]))
        state = apply_legacy_event_refs(state, event, declared=declared_claims)
        state = apply_event(state, event)

        for envelope in _tool_envelope_mappings(event):
            fact = tool_envelope_to_evidence_fact(envelope)
            evidence_id = str(fact.get("evidence_id") or "").strip()
            if not evidence_id:
                continue
            existing = state.evidence.get(evidence_id)
            if isinstance(existing, dict):
                state.evidence[evidence_id] = {**existing, **fact}
            else:
                state.evidence[evidence_id] = fact

        for judgement in _evidence_judgement_mappings(event):
            effects = judgements_to_workspace_effects([judgement])
            for effect in effects:
                evidence_id = str(effect.get("entity_id") or "").strip()
                if not evidence_id:
                    # A judgement whose evidence id could not be resolved is
                    # still a judgement that happened.  Dropping it here made
                    # the projection report 0 judgements while the engagement
                    # metrics counted 333 for the same run -- two numbers for
                    # one fact.  Record it unbound so the gap is visible.
                    state.journal.append(
                        {
                            "source": "evidence_judgement_projection",
                            "evidence_id": "",
                            "status": "unbound_evidence_ref",
                            "validation_depth": effect.get("validation_depth") or VALIDATION_NONE,
                            "reason": str(effect.get("reason") or "")[:400],
                        }
                    )
                    continue
                fact = state.evidence.setdefault(evidence_id, {"evidence_id": evidence_id})
                fact["judgement"] = {
                    "status": effect.get("status") or "",
                    "validation_depth": effect.get("validation_depth") or VALIDATION_NONE,
                    "reason": effect.get("reason") or "",
                    "source": "evidence_judge",
                }
                state.journal.append(
                    {
                        "source": "evidence_judgement_projection",
                        "evidence_id": evidence_id,
                        "status": effect.get("status") or "",
                        "validation_depth": effect.get("validation_depth") or VALIDATION_NONE,
                        "reason": effect.get("reason") or "",
                    }
                )
    state.registration_problems = list(dict.fromkeys(registration_problems))
    return state


def workspace_completion_advisory(
    engagement_id: str,
    events: Sequence[Mapping[str, Any]],
    definitions: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the completion/coverage view for the legacy graph.

    This is the C-2c adapter entry point and is the live finalize hard-gate
    (V2-D B1/B2): the legacy terminal nodes use it to block finalize when the
    completion invariant is unsatisfied. It is a projection/check, not a second
    runner, and does not make ``WorkspaceState`` the recovery source.
    """
    state = build_workspace_state_from_events(engagement_id, events)
    # Build the judgement ledger from the same events: the terminal-state view
    # and the report must read the same authority (design review 01).
    try:
        from .judgement_ledger import ledger_from_events

        ledger = ledger_from_events(tuple(events))
    except Exception:  # noqa: BLE001 - the advisory must never fail a run
        ledger = None
    return workspace_completion_advisory_from_state(state, definitions, ledger=ledger)


def workspace_completion_advisory_from_state(
    state: WorkspaceState,
    definitions: Mapping[str, Any],
    *,
    ledger: Any = None,
) -> dict[str, Any]:
    """Compute the completion/coverage advisory from an existing projection.

    ``workspace_completion_advisory`` builds the state first; callers that
    already hold a ``WorkspaceState`` (for example the Report Writer context)
    can use this form to avoid projecting the same event stream twice.
    """
    ready, blockers = check_completion(state, definitions, ledger=ledger)
    registration_problems = list(state.registration_problems or [])
    if registration_problems:
        ready = False
        blockers = [
            *blockers,
            *(
                {
                    "channel_id": problem,
                    "status": "candidate",
                    "validation_depth": VALIDATION_NONE,
                    "required_depth": VALIDATION_NONE,
                    "reason": "model_channel_without_identity",
                }
                for problem in registration_problems
            ),
        ]
    snapshot = evaluate_state(state, definitions, ledger=ledger)
    terminal_states = channel_terminal_states(state, definitions, ledger=ledger)
    return {
        "ready": ready,
        "phase": snapshot.phase,
        "legal_next_phases": list(snapshot.legal_next_phases),
        "blockers": list(blockers),
        "registration_problems": registration_problems,
        "channel_terminal_states": terminal_states,
    }
