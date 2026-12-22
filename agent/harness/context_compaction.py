from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from netsec_runtime_v3_contracts import (
    Observation,
    RunCheckpoint,
    RunContextCompaction,
    RunEvent,
    RunEventType,
    TaskSpec,
)

from agent.kernel.errors import RecoveryConflict
from agent.harness.context_compaction_metrics import (
    build_measured_compaction,
    measure_compaction_target,
)
from agent.verification.evidence_redaction import (
    redact_evidence_text,
    redact_evidence_value,
)
from agent.runtime.task_context_projection import task_contract_summary
from agent.providers.llm.token_count import estimate_token_count


DEFAULT_RETAIN_ENTRIES = 8
MIN_RETAIN_ENTRIES = 2
TOKEN_TRIGGER_MIN_PENDING_ENTRIES = 8
COMPACTION_TARGET_RATIO = 0.25
MAX_CHECKPOINT_OBSERVATIONS = 8
MAX_ARTIFACT_REFS = 8
MAX_ACTION_KINDS = 24
MAX_TERMINAL_CANDIDATES = 16


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _canonical(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _non_negative_int(value: Any) -> int:
    if value is None or isinstance(value, bool):
        return 0
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0
    return parsed if parsed >= 0 else 0


def _positive_int(value: Any) -> int:
    parsed = _non_negative_int(value)
    return parsed if parsed > 0 else 0


def _strict_positive_int(value: Any, *, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a positive integer")
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{name} must be a positive integer") from exc
    if parsed <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return parsed


def _mapping_int(value: Any, *keys: str) -> int:
    if not isinstance(value, Mapping):
        return 0
    for key in keys:
        parsed = _positive_int(value.get(key))
        if parsed:
            return parsed
    return 0


def _binding_window_tokens(value: Any) -> int:
    if not isinstance(value, Mapping):
        return 0
    budget = _positive_int(value.get("max_context_tokens"))
    provider_window = _positive_int(value.get("context_window_tokens"))
    if budget and provider_window:
        return min(budget, provider_window)
    return budget or provider_window


def context_window_tokens(task: TaskSpec) -> int:
    """Return the effective frozen model/context budget for planning.

    ``max_context_tokens`` is the role/profile budget selected for the run and
    is capped by the provider's physical ``context_window_tokens``. The binding
    frozen into TaskSpec metadata is authoritative so resume cannot silently
    switch to a later model configuration.
    """

    bindings = task.metadata.get("model_bindings")
    if isinstance(bindings, Mapping):
        planner = _binding_window_tokens(bindings.get("planner"))
        if planner:
            return planner
        for key in sorted(str(item) for item in bindings):
            selected = _binding_window_tokens(bindings.get(key))
            if selected:
                return selected
    return _binding_window_tokens(task.metadata)


def _planner_token_model(task: TaskSpec) -> tuple[str, str]:
    bindings = task.metadata.get("model_bindings")
    if isinstance(bindings, Mapping):
        planner = bindings.get("planner")
        if isinstance(planner, Mapping):
            return (
                str(planner.get("provider") or "").strip(),
                str(planner.get("model") or "").strip(),
            )
        for key in sorted(str(item) for item in bindings):
            candidate = bindings.get(key)
            if (
                isinstance(candidate, Mapping)
                and str(candidate.get("model") or "").strip()
            ):
                return (
                    str(candidate.get("provider") or "").strip(),
                    str(candidate.get("model") or "").strip(),
                )
    return ("", "")


def compaction_watermark_tokens(window_tokens: int) -> int:
    """Derive a cache-safe append-only working set below the provider ceiling.

    The frozen product invariant preserves the historically measured 316,800
    token watermark for a 900K profile and 320,000 for a 1M profile. Smaller
    profiles keep output/system/tool headroom instead of treating the provider
    maximum as a prompt target.
    """

    window = max(0, int(window_tokens))
    if not window:
        return 0
    if window <= 32_000:
        return max(1, int(window * 0.50))
    reserve = min(
        max(32_000, int(window * 0.12)),
        max(8_000, window // 3),
    )
    provider_limit = max(8_000, window - reserve)
    working_set = min(320_000, max(48_000, int(provider_limit * 0.40)))
    if window >= 900_000:
        working_set = max(316_800, working_set)
    return max(8_000, min(provider_limit, working_set))


def _compaction_policy(task: TaskSpec) -> tuple[int, int]:
    raw_policy = task.metadata.get("context_compaction")
    if raw_policy is None:
        policy: Mapping[str, Any] = {}
    elif isinstance(raw_policy, Mapping):
        policy = raw_policy
    else:
        raise ValueError("context_compaction policy must be an object")

    raw_trigger = policy.get("trigger_entries", policy.get("entries"))
    if raw_trigger is None and "context_compaction_entries" in task.metadata:
        raw_trigger = task.metadata.get("context_compaction_entries")
    explicit_trigger = (
        _strict_positive_int(raw_trigger, name="context_compaction.trigger_entries")
        if raw_trigger is not None
        else 0
    )

    raw_retain = policy.get("retain_entries", policy.get("retain"))
    if raw_retain is None and "context_compaction_retain_entries" in task.metadata:
        raw_retain = task.metadata.get("context_compaction_retain_entries")
    if raw_retain is not None:
        retain = _strict_positive_int(
            raw_retain,
            name="context_compaction.retain_entries",
        )
        if retain < MIN_RETAIN_ENTRIES:
            raise ValueError(
                f"context_compaction.retain_entries must be at least {MIN_RETAIN_ENTRIES}"
            )
    elif explicit_trigger:
        retain = min(
            DEFAULT_RETAIN_ENTRIES,
            max(MIN_RETAIN_ENTRIES, explicit_trigger - 2),
        )
    else:
        retain = DEFAULT_RETAIN_ENTRIES
    if explicit_trigger and explicit_trigger <= retain:
        raise ValueError(
            "context_compaction.trigger_entries must exceed retain_entries"
        )
    return explicit_trigger, retain


def _previous_summary(previous: RunContextCompaction | None) -> Mapping[str, Any]:
    if previous is None or not isinstance(previous.summary, Mapping):
        return {}
    return previous.summary


def _previous_counter(summary: Mapping[str, Any], key: str) -> Counter[str]:
    raw = summary.get(key)
    if not isinstance(raw, Mapping):
        return Counter()
    return Counter(
        {
            str(name)[:120]: count
            for name, value in raw.items()
            if (count := _positive_int(value))
        }
    )


def _bounded_merged_rows(
    previous: Mapping[str, Any],
    key: str,
    current: Sequence[Mapping[str, Any]],
    *,
    limit: int,
) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    raw_previous = previous.get(key)
    rows = list(raw_previous) if isinstance(raw_previous, (list, tuple)) else []
    rows.extend(current)
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        row = dict(raw)
        signature = _canonical(row)
        if signature in seen:
            continue
        seen.add(signature)
        merged.append(row)
    return merged[-limit:]


def _previous_strings(previous: Mapping[str, Any], key: str) -> list[str]:
    raw = previous.get(key)
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(item) for item in raw if str(item).strip()]


def _merge_strings(
    previous: Mapping[str, Any],
    key: str,
    current: Sequence[str],
    *,
    limit: int,
) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for item in (*_previous_strings(previous, key), *current):
        text = str(item).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        merged.append(text)
    return merged[-limit:]


def _summarize_prefix(
    rows: Sequence[Mapping[str, Any]],
    *,
    task: TaskSpec,
    previous: RunContextCompaction | None,
    observations: Sequence[Observation],
    latest_evaluator: Any | None,
    mutation_state: Mapping[str, Any],
    terminal_candidates: Sequence[str],
) -> dict[str, Any]:
    prior = _previous_summary(previous)
    action_counts = _previous_counter(prior, "action_counts")
    observation_kinds = _previous_counter(prior, "observation_kinds")
    observation_statuses = _previous_counter(prior, "observation_statuses")
    key_observations: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    artifact_refs: list[str] = []
    seen_artifacts: set[str] = set()
    evidence_backed = 0

    for raw in rows:
        entry_type = str(raw.get("entry_type") or "")
        if entry_type == "action":
            action = raw.get("action")
            if not isinstance(action, Mapping):
                continue
            tool = str(
                action.get("tool_id")
                or action.get("tool")
                or action.get("kind")
                or "action"
            )[:120]
            action_counts[tool] += 1
            continue
        if entry_type != "observation":
            continue
        raw_observation = raw.get("observation")
        if not isinstance(raw_observation, Mapping):
            continue
        try:
            observation = Observation.model_validate(raw_observation)
        except Exception:  # noqa: BLE001 - malformed history cannot be summarized
            continue
        observation_kinds[observation.kind] += 1
        observation_statuses[observation.status] += 1
        artifact_ref = _observation_artifact_ref(observation)
        if artifact_ref and artifact_ref not in seen_artifacts:
            seen_artifacts.add(artifact_ref)
            artifact_refs.append(artifact_ref)
        if observation.evidence_refs:
            evidence_backed += 1
        compact = {
            "turn": observation.step,
            "kind": observation.kind,
            "status": observation.status,
            "error_code": (
                observation.error_code.value if observation.error_code else ""
            ),
            "summary": redact_evidence_text(observation.summary, 240),
            "output_excerpt": redact_evidence_text(
                str(observation.payload.get("output_excerpt") or ""),
                200,
            ),
            "target": redact_evidence_text(observation.target, 160),
            "trust_level": (
                "target"
                if observation.trust_level == "capability"
                else observation.trust_level
            ),
            "has_evidence": bool(observation.evidence_refs),
            "has_artifact": bool(observation.artifact_refs or artifact_ref),
        }
        if artifact_ref:
            compact["artifact_ref"] = artifact_ref
        key_observations.append(compact)
        if observation.status != "ok" or observation.error_code is not None:
            unresolved.append(compact)

    if previous is not None:
        evidence_backed += _positive_int(prior.get("evidence_backed_observation_count"))

    latest_feedback: dict[str, Any] | None = None
    if latest_evaluator is not None:
        raw_feedback = (
            latest_evaluator.model_dump(mode="json")
            if hasattr(latest_evaluator, "model_dump")
            else dict(latest_evaluator)
            if isinstance(latest_evaluator, Mapping)
            else {}
        )
        latest_feedback = {
            "status": str(raw_feedback.get("status") or ""),
            "message": redact_evidence_text(
                str(raw_feedback.get("message") or ""),
                400,
            ),
            "submission_id": str(raw_feedback.get("submission_id") or "")[:160],
            "score": raw_feedback.get("score"),
        }
    elif isinstance(prior.get("latest_evaluator"), Mapping):
        latest_feedback = dict(prior["latest_evaluator"])

    pending = mutation_state.get("pending")
    pending_map = pending if isinstance(pending, Mapping) else {}
    pending_targets: list[str] = []
    for raw_mutation in pending_map.values():
        if not isinstance(raw_mutation, Mapping):
            continue
        target = redact_evidence_text(
            str(raw_mutation.get("target") or ""),
            160,
        )
        if target and target not in pending_targets:
            pending_targets.append(target)

    prior_range = prior.get("turn_range")
    prior_range = prior_range if isinstance(prior_range, Mapping) else {}
    turns = [int(row.get("turn") or 0) for row in rows]
    oldest_candidates: list[int] = []
    if isinstance(prior_range.get("oldest"), int):
        oldest_candidates.append(max(0, int(prior_range["oldest"])))
    if turns:
        oldest_candidates.append(min(turns))
    oldest_turn = min(oldest_candidates, default=0)
    latest_turn = max(
        _non_negative_int(prior_range.get("latest")),
        max(turns, default=0),
    )
    merged_terminal_candidates = _merge_strings(
        prior,
        "terminal_candidates",
        [str(item) for item in terminal_candidates if str(item).strip()],
        limit=MAX_TERMINAL_CANDIDATES,
    )
    return {
        "task_contract": task_contract_summary(task),
        "turn_range": {"oldest": oldest_turn, "latest": latest_turn},
        "action_counts": dict(
            sorted(action_counts.items(), key=lambda item: (-item[1], item[0]))[
                :MAX_ACTION_KINDS
            ]
        ),
        "observation_kinds": dict(sorted(observation_kinds.items())),
        "observation_statuses": dict(sorted(observation_statuses.items())),
        "key_observations": _bounded_merged_rows(
            prior,
            "key_observations",
            key_observations,
            limit=MAX_CHECKPOINT_OBSERVATIONS,
        ),
        "unresolved_observations": _bounded_merged_rows(
            prior,
            "unresolved_observations",
            unresolved,
            limit=MAX_CHECKPOINT_OBSERVATIONS,
        ),
        "artifact_refs": _merge_strings(
            prior,
            "artifact_refs",
            artifact_refs,
            limit=MAX_ARTIFACT_REFS,
        ),
        "restoration_required": bool(pending_map),
        "pending_mutation_count": len(pending_map),
        "pending_targets": pending_targets[:MAX_ARTIFACT_REFS],
        "latest_evaluator": latest_feedback,
        "terminal_candidates": merged_terminal_candidates,
        "evidence_backed_observation_count": evidence_backed,
        "canonical_observation_count": len(observations),
    }


def plan_context_compaction(
    *,
    task: TaskSpec,
    run_id: str,
    transcript: Sequence[Mapping[str, Any]],
    previous: RunContextCompaction | None,
    last_prompt_tokens: int,
    observations: Sequence[Observation],
    latest_evaluator: Any | None,
    mutation_state: Mapping[str, Any] | None = None,
    terminal_candidates: Sequence[str] = (),
    now: datetime | None = None,
) -> RunContextCompaction | None:
    """Create one deterministic compaction checkpoint at a high watermark.

    Between compactions provider history stays append-only. A compaction
    replaces only older history with one bounded, redacted checkpoint message
    and preserves complete action/observation pairs in the retained tail.
    Canonical events, evidence and artifact pointers are never deleted.
    """

    entries = tuple(transcript)
    oversized = next(
        (index for index, row in enumerate(entries) if not isinstance(row, Mapping)),
        None,
    )
    if oversized is not None:
        raise ValueError(f"transcript entry {oversized} is not an object")
    previous_cutoff = int(previous.through_entry_count if previous else 0)
    if previous is not None:
        if previous.run_id != run_id:
            raise ValueError("context compaction belongs to another run")
        if previous_cutoff >= len(entries):
            raise ValueError("previous context compaction does not leave a tail")
        if previous_cutoff + int(previous.retained_entry_count) > len(entries):
            raise ValueError("previous context compaction boundary is inconsistent")
    pending_entries = len(entries) - previous_cutoff
    appended_since_previous = len(entries) - (
        previous_cutoff
        + int(previous.retained_entry_count if previous is not None else 0)
    )
    if pending_entries <= 1:
        return None

    explicit_entries, retain_entries = _compaction_policy(task)
    window = context_window_tokens(task)
    watermark = compaction_watermark_tokens(window)
    explicit_trigger = bool(explicit_entries and pending_entries >= explicit_entries)
    token_trigger = bool(
        watermark
        and int(last_prompt_tokens) >= watermark
        and appended_since_previous >= TOKEN_TRIGGER_MIN_PENDING_ENTRIES
    )
    if not explicit_trigger and not token_trigger:
        return None

    action_positions = [
        index
        for index in range(previous_cutoff + 1, len(entries))
        if str(entries[index].get("entry_type") or "") == "action"
        and len(entries) - index <= retain_entries
    ]
    if not action_positions:
        return None

    target_tokens = max(1, int(watermark * COMPACTION_TARGET_RATIO)) if watermark else 0
    token_provider, token_model = _planner_token_model(task)
    entry_token_counts = [
        estimate_token_count(
            row,
            provider=token_provider,
            model=token_model,
        )
        for row in entries
    ]
    state = mutation_state if isinstance(mutation_state, Mapping) else {}
    selected_cutoff = action_positions[-1]
    selected_summary: dict[str, Any] | None = None
    for cutoff in action_positions:
        candidate_summary = _summarize_prefix(
            entries[previous_cutoff:cutoff],
            task=task,
            previous=previous,
            observations=observations,
            latest_evaluator=latest_evaluator,
            mutation_state=state,
            terminal_candidates=terminal_candidates,
        )
        measurement = measure_compaction_target(
            entry_token_counts=entry_token_counts,
            retained_from=cutoff,
            summary=candidate_summary,
            target_tokens=target_tokens,
            provider=token_provider,
            model=token_model,
        )
        if measurement.target_met is False:
            continue
        selected_cutoff = cutoff
        selected_summary = candidate_summary
        break
    if selected_summary is None:
        selected_summary = _summarize_prefix(
            entries[previous_cutoff:selected_cutoff],
            task=task,
            previous=previous,
            observations=observations,
            latest_evaluator=latest_evaluator,
            mutation_state=state,
            terminal_candidates=terminal_candidates,
        )

    retained = len(entries) - selected_cutoff
    selected_summary["retained_entry_count"] = retained
    selected_summary["compacted_entry_count"] = selected_cutoff
    selected_summary["checkpoint_note"] = (
        "Older raw turns were compacted into this bounded checkpoint. Canonical "
        "events and artifacts remain authoritative; use artifact_ref/artifact.read "
        "when older output details are needed."
    )
    safe_summary = redact_evidence_value(
        selected_summary,
        max_items=32,
        max_text=600,
    )
    return build_measured_compaction(
        run_id=run_id,
        generation=(int(previous.generation) + 1 if previous else 1),
        through_entry_count=selected_cutoff,
        through_turn=_through_turn(entries[:selected_cutoff]),
        trigger_reason=("entries" if explicit_trigger else "prompt_high_watermark"),
        trigger_prompt_tokens=max(0, int(last_prompt_tokens)),
        retained_entry_count=retained,
        watermark_tokens=watermark,
        target_tokens=target_tokens,
        entry_token_counts=entry_token_counts,
        summary=(
            dict(safe_summary)
            if isinstance(safe_summary, Mapping)
            else selected_summary
        ),
        provider=token_provider,
        model=token_model,
        compacted_at=now or _utc_now(),
    )


def context_compacted_event_payload(compaction: RunContextCompaction) -> dict[str, Any]:
    return {
        "compaction": compaction.model_dump(mode="json"),
        "generation": compaction.generation,
        "through_entry_count": compaction.through_entry_count,
        "retained_entry_count": compaction.retained_entry_count,
        "trigger_reason": compaction.trigger_reason,
        "summary": (
            "context compacted generation "
            f"{compaction.generation} after "
            f"{compaction.through_entry_count} entries"
        ),
    }


def context_compaction_idempotency_key(
    run_id: str,
    compaction: RunContextCompaction,
) -> str:
    return (
        f"context-compacted:{run_id}:{compaction.generation}:"
        f"{compaction.through_entry_count}"
    )


def checkpoint_context_fields(checkpoint: RunCheckpoint) -> dict[str, Any]:
    return {
        "context_generation": checkpoint.context_generation,
        "context_compaction": (
            checkpoint.context_compaction.model_dump(mode="json")
            if checkpoint.context_compaction is not None
            else None
        ),
    }


def model_prompt_tokens(model: Any) -> int:
    if not bool(getattr(model, "last_model_invocation", True)):
        return 0
    usage = getattr(model, "last_usage", {})
    if not isinstance(usage, Mapping):
        return 0
    return _positive_int(usage.get("prompt_tokens"))


def commit_context_compaction(
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    transcript: Sequence[Mapping[str, Any]],
    previous: RunContextCompaction | None,
    last_prompt_tokens: int,
    observations: Sequence[Observation],
    latest_evaluator: Any | None,
    mutation_state: Mapping[str, Any] | None,
    terminal_candidates: Sequence[str],
    make_checkpoint: Callable[..., RunCheckpoint],
    append_event: Callable[..., RunEvent | None] | None,
    save_checkpoint: Callable[[str, Mapping[str, Any]], None] | None,
) -> RunContextCompaction | None:
    """Plan and durably commit one compaction checkpoint.

    With an event store the compaction event and checkpoint share one
    transaction. With a lightweight in-memory checkpoint port the same bounded
    state is saved directly so portable runs retain the same semantics.
    """

    proposed = plan_context_compaction(
        task=task,
        run_id=run_id,
        transcript=transcript,
        previous=previous,
        last_prompt_tokens=last_prompt_tokens,
        observations=observations,
        latest_evaluator=latest_evaluator,
        mutation_state=mutation_state,
        terminal_candidates=terminal_candidates,
    )
    if proposed is None:
        return None
    checkpoint = make_checkpoint(
        run_id=run_id,
        observations=observations,
        next_step=step,
        latest_evaluator=latest_evaluator,
        context_compaction=proposed,
    )
    if append_event is not None:
        append_event(
            run_id,
            RunEventType.CONTEXT_COMPACTED,
            context_compacted_event_payload(proposed),
            actor="platform",
            idempotency_key=context_compaction_idempotency_key(run_id, proposed),
            checkpoint=checkpoint,
        )
    else:
        if save_checkpoint is None:
            raise ValueError("context compaction requires an event or checkpoint port")
        save_checkpoint(
            run_id,
            {
                "step": step,
                "pending_action": None,
                **checkpoint_context_fields(checkpoint),
                "observation_pointers": list(checkpoint.observation_pointers),
                "evidence_pointers": list(checkpoint.evidence_pointers),
                "artifact_pointers": list(checkpoint.artifact_pointers),
                "mutation_state": checkpoint.mutation_state,
                "latest_evaluator_feedback": (
                    latest_evaluator.model_dump(mode="json")
                    if hasattr(latest_evaluator, "model_dump")
                    else dict(latest_evaluator)
                    if isinstance(latest_evaluator, Mapping)
                    else None
                ),
                "last_prompt_tokens": 0,
            },
        )
    return proposed


def _event_owned_by_instance(event: RunEvent, agent_instance_id: str) -> bool:
    owner = str(event.payload.get("agent_instance_id") or "")
    if agent_instance_id:
        return not owner or owner == agent_instance_id
    return not owner


def _validate_compaction(
    compaction: RunContextCompaction,
    *,
    run_id: str,
    transcript_entry_count: int,
    error_type: type[Exception],
) -> None:
    if compaction.run_id != run_id:
        raise error_type("context compaction belongs to another run")
    if compaction.through_entry_count >= transcript_entry_count:
        raise error_type("context compaction boundary does not leave a transcript tail")
    if (
        compaction.through_entry_count + compaction.retained_entry_count
        > transcript_entry_count
    ):
        raise error_type("context compaction retained count exceeds transcript")
    if compaction.retained_entry_count < 0:
        raise error_type("context compaction retained count is invalid")


def restore_context_compaction_state(
    *,
    events: Sequence[RunEvent],
    checkpoint: RunCheckpoint | None,
    run_id: str,
    transcript_entry_count: int,
    agent_instance_id: str = "",
) -> tuple[RunContextCompaction | None, int]:
    """Restore the latest compaction and last measured prompt tokens fail-closed."""

    owned_events = tuple(
        event for event in events if _event_owned_by_instance(event, agent_instance_id)
    )
    compacted: list[RunContextCompaction] = []
    for event in owned_events:
        if event.event_type != RunEventType.CONTEXT_COMPACTED:
            continue
        raw = event.payload.get("compaction")
        if not isinstance(raw, Mapping):
            raise RecoveryConflict("context.compacted event lacks compaction payload")
        try:
            item = RunContextCompaction.model_validate(raw)
        except Exception as exc:  # noqa: BLE001 - persisted contract is invalid
            raise RecoveryConflict("context.compacted payload is invalid") from exc
        _validate_compaction(
            item,
            run_id=run_id,
            transcript_entry_count=transcript_entry_count,
            error_type=RecoveryConflict,
        )
        if compacted and item.generation != compacted[-1].generation + 1:
            raise RecoveryConflict("context compaction generations are not contiguous")
        if compacted and item.through_entry_count <= compacted[-1].through_entry_count:
            raise RecoveryConflict("context compaction boundary moved backwards")
        compacted.append(item)

    checkpoint_compaction = checkpoint.context_compaction if checkpoint else None
    if checkpoint_compaction is not None:
        _validate_compaction(
            checkpoint_compaction,
            run_id=run_id,
            transcript_entry_count=transcript_entry_count,
            error_type=RecoveryConflict,
        )
    if checkpoint is not None:
        expected_generation = int(checkpoint.context_generation or 0)
        if expected_generation and checkpoint_compaction is None:
            raise RecoveryConflict("checkpoint context generation lacks compaction")
        if checkpoint_compaction is not None and (
            checkpoint_compaction.generation != expected_generation
        ):
            raise RecoveryConflict(
                "checkpoint context generation does not match compaction"
            )
    if compacted:
        latest = compacted[-1]
        if checkpoint is not None:
            if checkpoint.context_generation != latest.generation:
                raise RecoveryConflict(
                    "checkpoint context generation lags durable compaction event"
                )
            if checkpoint_compaction is None or (
                checkpoint_compaction.model_dump(mode="json")
                != latest.model_dump(mode="json")
            ):
                raise RecoveryConflict(
                    "checkpoint compaction does not match durable compaction event"
                )
        return latest, _last_prompt_tokens(owned_events)
    if checkpoint_compaction is not None:
        raise RecoveryConflict(
            "checkpoint references compaction absent from durable event stream"
        )
    return None, _last_prompt_tokens(owned_events)


def restore_memory_context_compaction_state(
    previous: Mapping[str, Any],
    *,
    run_id: str,
    transcript_entry_count: int,
) -> tuple[RunContextCompaction | None, int]:
    prompt_tokens = _positive_int(previous.get("last_prompt_tokens"))
    raw_compaction = previous.get("context_compaction")
    expected_generation = _positive_int(previous.get("context_generation"))
    if isinstance(raw_compaction, Mapping):
        try:
            compaction = RunContextCompaction.model_validate(raw_compaction)
        except Exception as exc:  # noqa: BLE001 - persisted checkpoint is invalid
            raise RecoveryConflict("checkpoint compaction payload is invalid") from exc
        if compaction.run_id != run_id:
            raise RecoveryConflict("checkpoint compaction belongs to another run")
        if compaction.generation != expected_generation:
            raise RecoveryConflict(
                "checkpoint context generation does not match compaction"
            )
        if transcript_entry_count and (
            compaction.through_entry_count >= transcript_entry_count
        ):
            raise RecoveryConflict(
                "checkpoint compaction boundary does not leave a transcript tail"
            )
        return compaction, prompt_tokens
    if expected_generation:
        raise RecoveryConflict("checkpoint context generation lacks compaction")
    return None, prompt_tokens


def _last_prompt_tokens(events: Sequence[RunEvent]) -> int:
    for event in reversed(events):
        if event.event_type == RunEventType.CONTEXT_COMPACTED:
            return 0
        if event.event_type == RunEventType.MODEL_DECISION:
            usage = event.payload.get("usage")
            prompt = _positive_int(
                usage.get("prompt_tokens") if isinstance(usage, Mapping) else 0
            )
            if prompt:
                return prompt
        if event.event_type == RunEventType.OBSERVATION_RECORDED:
            observation = event.payload.get("observation")
            if not isinstance(observation, Mapping):
                continue
            payload = observation.get("payload")
            usage = payload.get("usage") if isinstance(payload, Mapping) else None
            prompt = _positive_int(
                usage.get("prompt_tokens") if isinstance(usage, Mapping) else 0
            )
            if prompt:
                return prompt
    return 0


def _through_turn(rows: Sequence[Mapping[str, Any]]) -> int:
    turns = [int(row.get("turn") or 0) for row in rows]
    return max(turns, default=0)


def _observation_artifact_ref(observation: Observation) -> str:
    for evidence in observation.evidence_refs:
        if evidence.artifact is not None:
            return evidence.artifact.artifact_id
    if observation.artifact_refs:
        return observation.artifact_refs[0].artifact_id
    return ""
