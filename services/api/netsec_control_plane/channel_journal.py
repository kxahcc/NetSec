"""Channel-level testing journal with difficulty-aware planning signals.

Every web attack channel (URL/finding) or host service gets a first-class
journal entry: what was tried, why it failed, what evidence exists and what
the next action should be.  The model sees a compact difficulty summary
instead of raw history, so long web/host runs can recover without context
loss and the planner can prune unproductive branches before they exhaust the
budget.

This is the NetSec V2 adaptation of the Memory Subsystem + Task Difficulty
Assessment (TDA) idea from PentestGPT v2, built on the platform's existing
event-sourced control plane: tool-loop turns are projected here as attempt
rows, and evidence verdicts are recorded as channel state transitions.
"""

from __future__ import annotations

import json
import hashlib
import threading
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .workspace_state import normalize_evidence_ref_ids


CHANNEL_JOURNAL_SCHEMA_VERSION = "netsec.channel_journal/1"
DIFFICULTY_SCHEMA_VERSION = "netsec.difficulty_signals/1"

DEFAULT_MAX_ATTEMPTS = 16
DEFAULT_MAX_TURNS = 28
DEFAULT_CONTEXT_WINDOW_TURNS = 24
MAX_ATTEMPTS_KEPT = 30


class ChannelAttempt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attempt_id: str
    turn_index: int = 0
    tool_id: str = ""
    status: Literal["completed", "failed", "suppressed", "skipped", "waiting_user", "waiting_agent"] = "completed"
    summary: str = Field(default="", max_length=2000)
    failure_category: str = Field(default="", max_length=160)
    envelope_id: str = Field(default="", max_length=200)
    evidence_ref_ids: tuple[str, ...] = Field(default_factory=tuple)
    duration_ms: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DifficultySignals(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.difficulty_signals/1"] = DIFFICULTY_SCHEMA_VERSION
    attempt_count: int = 0
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    horizon_remaining: float = 1.0
    evidence_confidence: float = 0.0
    context_load: float = 0.0
    historical_success: float = 0.0
    tractability: Literal["high", "medium", "low", "intractable", "unknown"] = "unknown"

    def as_compact(self) -> dict[str, Any]:
        return {
            "attempt_count": self.attempt_count,
            "max_attempts": self.max_attempts,
            "horizon_remaining": round(self.horizon_remaining, 2),
            "evidence_confidence": round(self.evidence_confidence, 2),
            "context_load": round(self.context_load, 2),
            "historical_success": round(self.historical_success, 2),
            "tractability": self.tractability,
        }


class ChannelEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel_id: str
    engagement_id: str
    kind: Literal["web", "host"] = "host"
    label: str = Field(default="", max_length=2048)
    target: str = Field(default="", max_length=2048)
    finding_id: str = Field(default="", max_length=320)
    status: Literal["open", "in_progress", "validated", "rejected", "deferred", "done"] = "open"
    verdict: Literal["unresolved", "confirmed", "refuted", "deferred"] = "unresolved"
    priority: Literal["low", "medium", "high"] = "medium"
    attempts: tuple[ChannelAttempt, ...] = Field(default_factory=tuple)
    evidence_ref_ids: tuple[str, ...] = Field(default_factory=tuple)
    failure_modes: dict[str, int] = Field(default_factory=dict)
    dominant_failure_mode: str = Field(default="", max_length=160)
    correlation_group: str = Field(default="", max_length=320)
    next_action: str = Field(default="", max_length=2000)
    difficulty: DifficultySignals = Field(default_factory=DifficultySignals)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def turns_used(self) -> int:
        return max((attempt.turn_index for attempt in self.attempts), default=0)

    def recompute_difficulty(self, *, max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> None:
        """Recompute the four TDA signals from current channel state.

        Horizon estimation: how much of the per-channel attempt budget is
        left.  Evidence confidence: how much independent evidence exists.
        Context load: how much of the model context window this channel has
        consumed through turns.  Historical success: resolved verdicts and
        completed attempts vs failures.
        """

        attempt_count = len(self.attempts)
        evidence_count = len(self.evidence_ref_ids)
        # Projected web-traffic attempts carry turn_index=0 (they are not LLM
        # turns); use the attempt count as the effort proxy so context load
        # still rises for channels exercised through replay/intruder/browser.
        turns_used = max(self.turns_used(), attempt_count)
        horizon_remaining = max(0.0, 1.0 - (attempt_count / max(max_attempts, 1)))
        context_load = min(1.0, turns_used / DEFAULT_CONTEXT_WINDOW_TURNS)
        evidence_confidence = min(1.0, 0.2 + 0.27 * evidence_count)
        failure_modes: dict[str, int] = {}
        for attempt in self.attempts:
            mode = (attempt.failure_category or "").strip()
            if mode:
                failure_modes[mode] = failure_modes.get(mode, 0) + 1
        dominant_failure_mode = max(failure_modes, key=lambda key: failure_modes[key]) if failure_modes else ""
        completed = sum(
            1
            for attempt in self.attempts
            if attempt.status == "completed" and not attempt.failure_category
        )
        failed = sum(1 for attempt in self.attempts if attempt.status == "failed")
        if self.verdict == "confirmed":
            historical_success = 1.0
        elif self.verdict == "refuted":
            historical_success = 0.0
        elif completed + failed > 0:
            historical_success = completed / (completed + failed)
        else:
            historical_success = 0.0
        if attempt_count == 0 and evidence_count == 0:
            tractability = "unknown"
        elif attempt_count >= max_attempts or (context_load >= 1.0 and evidence_confidence < 0.35):
            tractability = "intractable"
        elif attempt_count >= max(4, int(max_attempts * 0.6)) and evidence_confidence < 0.5 and historical_success < 0.4:
            tractability = "low"
        elif evidence_confidence >= 0.65 and historical_success >= 0.5:
            tractability = "high"
        else:
            tractability = "medium"
        if not self.correlation_group.strip():
            self.correlation_group = _correlation_group_for_target(self.target)
        self.difficulty = DifficultySignals(
            attempt_count=attempt_count,
            max_attempts=max_attempts,
            horizon_remaining=horizon_remaining,
            evidence_confidence=evidence_confidence,
            context_load=context_load,
            historical_success=historical_success,
            tractability=tractability,
        )
        self.failure_modes = failure_modes
        self.dominant_failure_mode = dominant_failure_mode
        self.updated_at = datetime.now(timezone.utc)


class ChannelJournalStore:
    """Persisted per-engagement channel journal (JSON file, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/channel-journal.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        # Bytes most recently written, so a no-op upsert does not rewrite the
        # whole file.  The journal is upserted on every channel mutation and most
        # of those leave the document identical.
        self._last_written = ""

    def list(self, engagement_id: str) -> tuple[ChannelEntry, ...]:
        rows = self._read().entries
        return tuple(row for row in rows if row.engagement_id == engagement_id)

    def get(self, engagement_id: str, channel_id: str) -> ChannelEntry | None:
        return next(
            (
                row
                for row in self._read().entries
                if row.engagement_id == engagement_id and row.channel_id == channel_id
            ),
            None,
        )

    def prune(self, keep_engagement_ids: set[str]) -> dict[str, int]:
        """Drop journal rows whose engagement no longer exists.

        The journal is a per-channel planning aid that is rewritten in full on
        every mutation, so rows for deleted/archived engagements are pure
        overhead: they inflate the file (tens of MB after a few dozen runs) and
        every tool-loop turn pays the read/write cost.  Only rows whose
        engagement id is not in ``keep_engagement_ids`` are removed.
        """

        with self._lock:
            document = self._read()
            rows = list(document.entries)
            kept = [row for row in rows if row.engagement_id in keep_engagement_ids]
            removed = len(rows) - len(kept)
            if removed <= 0:
                return {"removed_entries": 0, "kept_entries": len(rows), "removed_engagements": 0}
            removed_engagements = {row.engagement_id for row in rows} - {
                row.engagement_id for row in kept
            }
            self._write(document.model_copy(update={"entries": tuple(kept)}))
            return {
                "removed_entries": removed,
                "kept_entries": len(kept),
                "removed_engagements": len(removed_engagements),
            }

    def ensure(
        self,
        engagement_id: str,
        *,
        channel_id: str,
        kind: Literal["web", "host"] = "host",
        label: str = "",
        target: str = "",
        finding_id: str = "",
        priority: Literal["low", "medium", "high"] = "medium",
    ) -> ChannelEntry:
        channel_id = (channel_id or "").strip()
        if not channel_id:
            channel_id = f"channel_{uuid4().hex}"
        with self._lock:
            document = self._read()
            rows = list(document.entries)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id and row.channel_id == channel_id
                ),
                None,
            )
            if index is None:
                correlation_group = _correlation_group_for_target(target)
                entry = ChannelEntry(
                    channel_id=channel_id,
                    engagement_id=engagement_id,
                    kind=kind,
                    label=(label or target or channel_id).strip()[:2048],
                    target=(target or "").strip()[:2048],
                    finding_id=(finding_id or "").strip()[:320],
                    priority=priority,
                    correlation_group=correlation_group,
                )
                entry.recompute_difficulty()
                rows.append(entry)
                self._write(document.model_copy(update={"entries": tuple(rows)}))
                return entry
            current = rows[index]
            # A no-op ensure must not bump ``updated_at``: otherwise every poll
            # that re-ensures a channel it already knows rewrites the whole file.
            if (
                current.kind == kind
                and (not label.strip() or current.label == label.strip()[:2048])
                and (not target.strip() or current.target == target.strip()[:2048])
                and (not finding_id.strip() or current.finding_id == finding_id.strip()[:320])
            ):
                return current
            changes: dict[str, Any] = {
                "kind": kind,
                "updated_at": datetime.now(timezone.utc),
            }
            if label.strip():
                changes["label"] = label.strip()[:2048]
            if target.strip():
                changes["target"] = target.strip()[:2048]
            if finding_id.strip():
                changes["finding_id"] = finding_id.strip()[:320]
            updated = current.model_copy(update=changes)
            rows[index] = updated
            self._write(document.model_copy(update={"entries": tuple(rows)}))
            return updated

    def append_attempt(
        self,
        engagement_id: str,
        channel_id: str,
        attempt: ChannelAttempt,
    ) -> ChannelEntry | None:
        with self._lock:
            entry = self.get(engagement_id, channel_id)
            if entry is None:
                return None
            document = self._read()
            rows = list(document.entries)
            index = next(
                i
                for i, row in enumerate(rows)
                if row.engagement_id == engagement_id and row.channel_id == channel_id
            )
            if any(item.attempt_id == attempt.attempt_id for item in entry.attempts):
                return entry
            attempts = (*entry.attempts, attempt)[-MAX_ATTEMPTS_KEPT:]
            evidence = tuple(dict.fromkeys((*entry.evidence_ref_ids, *attempt.evidence_ref_ids)))[:32]
            updated = entry.model_copy(
                update={
                    "attempts": attempts,
                    "evidence_ref_ids": evidence,
                    "status": "in_progress" if entry.status in {"open", "in_progress"} else entry.status,
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            updated.recompute_difficulty()
            rows[index] = updated
            self._write(document.model_copy(update={"entries": tuple(rows)}))
            return updated

    def set_verdict(
        self,
        engagement_id: str,
        channel_id: str,
        *,
        verdict: Literal["unresolved", "confirmed", "refuted", "deferred"],
        summary: str = "",
        evidence_ref_ids: tuple[str, ...] = (),
        source_turn_index: int = 0,
        next_action: str = "",
    ) -> ChannelEntry | None:
        with self._lock:
            entry = self.get(engagement_id, channel_id)
            if entry is None:
                return None
            document = self._read()
            rows = list(document.entries)
            index = next(
                i
                for i, row in enumerate(rows)
                if row.engagement_id == engagement_id and row.channel_id == channel_id
            )
            status_map: dict[str, str] = {
                "confirmed": "validated",
                "refuted": "rejected",
                "deferred": "deferred",
                "unresolved": "open",
            }
            supplied = normalize_evidence_ref_ids(evidence_ref_ids)
            evidence = tuple(dict.fromkeys((*entry.evidence_ref_ids, *supplied)))[:32]
            if verdict == "confirmed" and not supplied:
                # The model recorded a verdict without repeating the evidence
                # ids.  The channel's own attempts already carry the tool
                # evidence that was executed against *this* channel, so bind
                # that instead of leaving a confirmed verdict with no
                # target-bound ref -- which the terminal-state projection
                # correctly refuses to count (`confirmed_without_evidence_ref`,
                # measured on eng_..r8: 13 confirmed L4/L5 channels downgraded to
                # unresolved, so a run with readback proof reported 9 findings).
                attempt_evidence = tuple(
                    dict.fromkeys(
                        ref
                        for attempt in entry.attempts
                        for ref in normalize_evidence_ref_ids(attempt.evidence_ref_ids)
                    )
                )
                evidence = tuple(dict.fromkeys((*entry.evidence_ref_ids, *attempt_evidence)))[:32]
            attempts = entry.attempts
            verdict_attempt = ChannelAttempt(
                attempt_id=(
                    f"verdict_{source_turn_index}_"
                    f"{hashlib.sha256(channel_id.encode('utf-8', errors='replace')).hexdigest()[:12]}"
                ),
                turn_index=source_turn_index,
                tool_id="channel_assessment",
                status="completed",
                summary=(summary.strip() or f"verdict={verdict}")[:2000],
                evidence_ref_ids=evidence_ref_ids,
            )
            if not any(item.attempt_id == verdict_attempt.attempt_id for item in attempts):
                attempts = (*attempts, verdict_attempt)[-MAX_ATTEMPTS_KEPT:]
            updated = entry.model_copy(
                update={
                    "verdict": verdict,
                    "status": status_map[verdict],
                    "evidence_ref_ids": evidence,
                    "attempts": attempts,
                    "next_action": (next_action.strip() or entry.next_action)[:2000],
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            updated.recompute_difficulty()
            rows[index] = updated
            self._write(document.model_copy(update={"entries": tuple(rows)}))
            return updated

    def set_next_action(self, engagement_id: str, channel_id: str, next_action: str) -> ChannelEntry | None:
        with self._lock:
            entry = self.get(engagement_id, channel_id)
            if entry is None:
                return None
            cleaned = next_action.strip()[:2000]
            # Nothing to change: returning before touching ``updated_at`` keeps the
            # document byte-identical, which is what lets the write path skip the
            # whole-file rewrite. Bumping the timestamp for a no-op made every
            # call a real write.
            if entry.next_action == cleaned:
                return entry
            document = self._read()
            rows = list(document.entries)
            index = next(
                i
                for i, row in enumerate(rows)
                if row.engagement_id == engagement_id and row.channel_id == channel_id
            )
            updated = entry.model_copy(
                update={
                    "next_action": cleaned,
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            rows[index] = updated
            self._write(document.model_copy(update={"entries": tuple(rows)}))
            return updated

    def project_tool_loop_turn(
        self,
        engagement_id: str,
        *,
        task: dict[str, Any],
        metadata: dict[str, Any],
        tool_result_envelopes: tuple[dict[str, Any], ...],
        evidence_ref_ids: tuple[str, ...] = (),
        turn_index: int = 0,
        status: str = "running",
        summary: str = "",
    ) -> tuple[ChannelEntry, ...]:
        """Project one tool-loop turn into the channel journal.

        Every real tool envelope becomes an attempt row on its channel
        (URL/finding when derivable, otherwise the host run).  A final
        ``web_assessment_candidate.channel_verdicts`` block updates verdicts,
        evidence refs and next actions.  Projection is best-effort and
        idempotent: attempts are keyed by envelope id.

        A channel's next action is the one the *model* stated for it, in that
        verdict, or the one an operator recorded against it.  The turn's own
        bookkeeping note ("continue the LLM tool loop") is a fact about the run,
        not about any channel, and stamping it on every touched channel made the
        channel list read "尝试 N 次 · ... / 携带压缩后的观测结果继续 LLM 工具循环。"
        sixteen times over -- a per-channel field carrying nothing about the
        channel, in whatever language the run happened to be in.
        """

        touched: dict[str, ChannelEntry] = {}
        host_run_id = str(metadata.get("host_run_id") or task.get("host_run_id") or "").strip()
        for envelope in tool_result_envelopes:
            if not isinstance(envelope, dict):
                continue
            channel_id, kind, label, target, finding_id = _channel_identity_from_envelope(
                envelope,
                host_run_id=host_run_id,
            )
            if not channel_id:
                # Not bound to a target, candidate finding or Host run: the
                # action belongs to the worker runtime, not to a test channel.
                continue
            self.ensure(
                engagement_id,
                channel_id=channel_id,
                kind=kind,
                label=label,
                target=target,
                finding_id=finding_id,
            )
            attempt_id = f"attempt_{envelope.get('envelope_id') or uuid4().hex}"
            attempt = ChannelAttempt(
                attempt_id=attempt_id,
                turn_index=turn_index,
                tool_id=str(envelope.get("tool_id") or ""),
                status=_attempt_status_for_envelope(envelope),
                summary=str(envelope.get("summary") or "")[:2000],
                failure_category=str(envelope.get("failure_category") or "")[:160],
                envelope_id=str(envelope.get("envelope_id") or ""),
                evidence_ref_ids=tuple(
                    normalize_evidence_ref_ids(envelope.get("evidence_refs"))
                )[:8],
                duration_ms=_safe_int(envelope.get("duration_ms")),
            )
            updated = self.append_attempt(engagement_id, channel_id, attempt)
            if updated is not None:
                touched[channel_id] = updated
        candidate = metadata.get("web_assessment_candidate")
        verdicts = (
            (candidate.get("channel_verdicts") or ())
            if isinstance(candidate, dict) and isinstance(candidate.get("channel_verdicts"), (list, tuple))
            else ()
        )
        for verdict in verdicts:
            if not isinstance(verdict, dict):
                continue
            channel_id, kind, label, target, finding_id = _channel_identity_from_verdict(
                verdict,
                host_run_id=host_run_id,
            )
            if not channel_id:
                continue
            self.ensure(
                engagement_id,
                channel_id=channel_id,
                kind=kind,
                label=label,
                target=target,
                finding_id=finding_id,
            )
            verdict_value = str(verdict.get("verdict") or "unresolved").strip().lower()
            if verdict_value not in {"confirmed", "refuted", "deferred", "unresolved"}:
                verdict_value = "unresolved"
            updated = self.set_verdict(
                engagement_id,
                channel_id,
                verdict=verdict_value,  # type: ignore[arg-type]
                summary=str(verdict.get("summary") or ""),
                evidence_ref_ids=tuple(
                    normalize_evidence_ref_ids(
                        verdict.get("evidence_refs")
                        or verdict.get("evidence_ref_ids")
                        or ()
                    )
                ),
                source_turn_index=turn_index,
                next_action=str(verdict.get("next_action") or ""),
            )
            if updated is not None:
                touched[channel_id] = updated
        return tuple(touched.values())

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(entries=())
        try:
            raw = self.path.read_text(encoding="utf-8")
            payload = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            return _Document(entries=())
        self._last_written = raw
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(entries=())

    def _write(self, document: Any) -> None:
        # Compact separators instead of ``indent=2``: the file is machine-read
        # only, and the indentation inflated it roughly twofold (204 entries were
        # 2.26 MB) on every full rewrite.  Combined with the unchanged-document
        # short circuit this removes most of the remaining write traffic without a
        # storage-format migration.
        payload = json.dumps(
            document.model_dump(mode="json"),
            ensure_ascii=False,
            separators=(",", ":"),
        )
        if payload == self._last_written:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(payload, encoding="utf-8")
        temporary.replace(self.path)
        self._last_written = payload


def host_target_channel_entries(
    state: Any,
    *,
    host_run_id: str,
    run_status: str = "",
) -> tuple[ChannelEntry, ...]:
    """Project one persistent Host target state into channel read models.

    The new target loop owns hypotheses and obligations in typed state.  The
    channel journal predates that loop, so reading only the JSON journal made
    the dashboard show Stage-1 URL probes while the Host Agent's real hypotheses
    were absent.  This projection is read-only and derives every row from the
    same Host state the Agent uses.
    """

    obligations = getattr(state, "obligations", {}) or {}
    if not isinstance(obligations, Mapping):
        obligations = {}
    hypotheses = getattr(state, "hypotheses", ()) or ()
    recent_results = tuple(
        row
        for row in (getattr(state, "recent_results", ()) or ())
        if isinstance(row, Mapping)
    )
    session_status = (
        str(
            run_status
            or getattr(state, "terminal_status", "")
            or ""
        )
        .strip()
        .lower()
    )
    terminal_run = session_status in {"failed", "cancelled", "budget_exhausted"}

    rows: list[dict[str, Any]] = [
        dict(row)
        for row in obligations.values()
        if isinstance(row, Mapping)
    ]
    known_ids = {
        str(row.get("id") or row.get("obligation_id") or "").strip()
        for row in rows
    }
    linked_hypothesis_ids = {
        str(row.get("source_hypothesis_id") or "").strip()
        for row in rows
        if str(row.get("source_hypothesis_id") or "").strip()
    }
    for hypothesis in hypotheses:
        if not isinstance(hypothesis, Mapping):
            continue
        hypothesis_id = str(
            hypothesis.get("id") or hypothesis.get("hypothesis_id") or ""
        ).strip()
        obligation_id = f"obligation:hypothesis:{hypothesis_id}"
        if (
            not hypothesis_id
            or hypothesis_id in known_ids
            or hypothesis_id in linked_hypothesis_ids
            or obligation_id in known_ids
        ):
            continue
        rows.append(
            {
                "id": hypothesis_id,
                "claim": hypothesis.get("claim") or "",
                "claim_class": (
                    hypothesis.get("claim_class")
                    or hypothesis.get("class")
                    or hypothesis.get("category")
                    or ""
                ),
                "claim_kind": hypothesis.get("claim_kind") or "finding",
                "target": hypothesis.get("target") or "",
                "status": hypothesis.get("status") or "testing",
                "evidence_refs": tuple(hypothesis.get("evidence_refs") or ()),
            }
        )

    entries: list[ChannelEntry] = []
    for row in rows:
        channel_id = str(
            row.get("id") or row.get("obligation_id") or row.get("claim_id") or ""
        ).strip()
        if not channel_id:
            continue
        target = str(row.get("target") or "").strip()
        claim_class = str(
            row.get("claim_class")
            or row.get("class")
            or row.get("category")
            or ""
        ).strip()
        declared_status = str(row.get("status") or "pending").strip().lower()
        evidence_refs = tuple(
            normalize_evidence_ref_ids(
                row.get("evidence_refs") or row.get("evidence_ref_ids") or ()
            )
        )[:32]
        if declared_status == "accepted":
            verdict = "confirmed"
            status = "validated"
        elif declared_status == "refuted":
            verdict = "refuted"
            status = "rejected"
        elif terminal_run:
            verdict = "deferred"
            status = "deferred"
        elif declared_status in {"testing", "in_progress", "running"}:
            verdict = "unresolved"
            status = "in_progress"
        else:
            verdict = "unresolved"
            status = "open"

        evidence_set = set(evidence_refs)
        attempts: list[ChannelAttempt] = []
        for index, result in enumerate(recent_results):
            result_refs = set(
                normalize_evidence_ref_ids(result.get("evidence_refs") or ())
            )
            request_arguments = (
                result.get("request_arguments")
                if isinstance(result.get("request_arguments"), Mapping)
                else {}
            )
            result_target = str(
                request_arguments.get("url")
                or request_arguments.get("target")
                or result.get("target")
                or ""
            ).strip()
            if not (result_refs & evidence_set) and not (
                target
                and result_target
                and target.rstrip("/") == result_target.rstrip("/")
            ):
                continue
            call_id = str(result.get("call_id") or f"result-{index}").strip()
            raw_status = str(result.get("status") or "").strip().lower()
            attempt_status: Literal[
                "completed",
                "failed",
                "suppressed",
                "skipped",
                "waiting_user",
                "waiting_agent",
            ]
            if raw_status in {"success", "succeeded", "completed", "ok", "partial"}:
                attempt_status = "completed"
            elif raw_status in {"waiting_user", "waiting_agent"}:
                attempt_status = "waiting_user" if raw_status == "waiting_user" else "waiting_agent"
            elif raw_status in {"blocked", "cancelled", "skipped"}:
                attempt_status = "skipped"
            else:
                attempt_status = "failed"
            attempts.append(
                ChannelAttempt(
                    attempt_id=f"host_target:{host_run_id}:{call_id}",
                    turn_index=max(0, int(result.get("turn_index") or 0)),
                    tool_id=str(result.get("tool_id") or ""),
                    status=attempt_status,
                    summary=str(result.get("summary") or "")[:2000],
                    failure_category=str(
                        result.get("error") if attempt_status == "failed" else ""
                    )[:160],
                    envelope_id=str(result.get("envelope_id") or ""),
                    evidence_ref_ids=tuple(sorted(result_refs))[:8],
                    duration_ms=max(0, int(result.get("duration_ms") or 0)),
                )
            )
        entry = ChannelEntry(
            channel_id=channel_id,
            engagement_id=str(getattr(state, "engagement_id", "") or ""),
            kind="host",
            label=str(row.get("claim") or target or claim_class or channel_id)[:2048],
            target=target,
            finding_id=channel_id,
            status=status,
            verdict=verdict,
            priority="high" if claim_class and claim_class not in {"target_review"} else "medium",
            attempts=tuple(attempts)[-30:],
            evidence_ref_ids=evidence_refs,
        )
        entry.recompute_difficulty()
        entries.append(entry)
    return tuple(entries)


def merge_channel_entries(*groups: Iterable[ChannelEntry]) -> tuple[ChannelEntry, ...]:
    """Merge journal rows with state-derived rows; typed state wins by id."""

    merged: dict[str, ChannelEntry] = {}
    for group in groups:
        for entry in group:
            merged[entry.channel_id] = entry
    return tuple(
        sorted(
            merged.values(),
            key=lambda entry: (entry.status == "done", entry.updated_at, entry.channel_id),
        )
    )


class ChannelJournalListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CHANNEL_JOURNAL_SCHEMA_VERSION
    engagement_id: str
    entries: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0
    summary: dict[str, Any] = Field(default_factory=dict)


class ChannelJournalEntryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CHANNEL_JOURNAL_SCHEMA_VERSION
    engagement_id: str
    entry: dict[str, Any]


class ChannelJournalRecordRequest(BaseModel):
    """Operator/worker mutation for one channel entry.

    ``verdict`` and ``next_action`` are optional; when present the store
    updates the durable channel state instead of only appending an attempt.
    """

    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    channel_id: str = Field(min_length=1, max_length=320)
    kind: Literal["web", "host"] = "host"
    label: str = Field(default="", max_length=2048)
    target: str = Field(default="", max_length=2048)
    finding_id: str = Field(default="", max_length=320)
    priority: Literal["low", "medium", "high"] = "medium"
    verdict: Literal["unresolved", "confirmed", "refuted", "deferred"] = "unresolved"
    next_action: str = Field(default="", max_length=2000)
    summary: str = Field(default="", max_length=2000)
    evidence_ref_ids: tuple[str, ...] = Field(default_factory=tuple)


class ChannelJournalRecordResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CHANNEL_JOURNAL_SCHEMA_VERSION
    engagement_id: str
    channel_id: str
    entry: dict[str, Any]


def journal_summary_payload(
    entries: tuple[ChannelEntry, ...],
    *,
    limit: int = 8,
    skill_catalog: dict[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    """Compact model/UI-facing summary of channel state and difficulty."""

    blocker_counts: dict[str, dict[str, int]] = {}
    for entry in entries:
        for mode, count in entry.failure_modes.items():
            bucket = blocker_counts.setdefault(mode, {"channel_count": 0, "attempt_count": 0})
            bucket["channel_count"] += 1
            bucket["attempt_count"] += count
    shared_blockers = tuple(
        {
            "failure_mode": mode,
            "channel_count": bucket["channel_count"],
            "attempt_count": bucket["attempt_count"],
        }
        for mode, bucket in sorted(
            blocker_counts.items(),
            key=lambda item: (-item[1]["attempt_count"], item[0]),
        )[:6]
    )
    ranked = sorted(
        entries,
        key=lambda item: _channel_value_score(item),
        reverse=True,
    )
    ordered = sorted(
        entries,
        key=lambda item: (
            {"confirmed": 0, "in_progress": 1, "open": 2, "deferred": 3, "rejected": 4, "validated": 0}.get(
                item.status, 5
            ),
            item.updated_at,
        ),
        reverse=False,
    )
    visible = tuple(ordered[:limit])
    catalog = skill_catalog or {}
    def _recommended_skills(entry: ChannelEntry) -> tuple[str, ...]:
        mode = entry.dominant_failure_mode.lower()
        return tuple(
            dict.fromkeys(
                skill
                for keyword, skills in catalog.items()
                if keyword in mode
                for skill in skills
            )
        )
    return {
        "count": len(entries),
        "shared_blockers": shared_blockers,
        "priority_channels": [
            {
                "channel_id": entry.channel_id,
                "label": entry.label,
                "target": entry.target,
                "status": entry.status,
                "verdict": entry.verdict,
                "evidence_confidence": entry.difficulty.evidence_confidence,
                "historical_success": entry.difficulty.historical_success,
                "attempt_count": len(entry.attempts),
                "value_score": _channel_value_score(entry),
            }
            for entry in ranked[:5]
        ],
        "entries": [
            {
                "channel_id": entry.channel_id,
                "kind": entry.kind,
                "label": entry.label,
                "target": entry.target,
                "finding_id": entry.finding_id,
                "status": entry.status,
                "verdict": entry.verdict,
                "priority": entry.priority,
                "attempt_count": len(entry.attempts),
                "evidence_ref_count": len(entry.evidence_ref_ids),
                "dominant_failure_mode": entry.dominant_failure_mode,
                "correlation_group": entry.correlation_group,
                "recommended_skills": list(_recommended_skills(entry)),
                "next_action": entry.next_action,
                "difficulty": entry.difficulty.as_compact(),
            }
            for entry in visible
        ],
    }


def _channel_identity_from_envelope(
    envelope: dict[str, Any],
    *,
    host_run_id: str,
) -> tuple[str, Literal["web", "host"], str, str, str]:
    arguments = envelope.get("request_arguments") if isinstance(envelope.get("request_arguments"), dict) else {}
    target = ""
    for key in ("url", "base_url", "target", "host", "domain"):
        candidate = str(arguments.get(key) or "").strip()
        if candidate:
            target = candidate
            break
    finding_id = str(arguments.get("finding_id") or "").strip()
    if not target and isinstance(envelope.get("command"), (list, tuple)):
        for token in envelope["command"]:
            text = str(token or "")
            if text.startswith(("http://", "https://")):
                target = text
                break
    if not target:
        for ref in envelope.get("evidence_refs") or ():
            if not isinstance(ref, dict):
                continue
            value = str(ref.get("source_uri") or ref.get("uri") or "").strip()
            if value.startswith(("http://", "https://")):
                target = value
                break
    if target:
        channel_id = target.strip().lower()
        return channel_id, "web", target, target, finding_id
    if finding_id:
        return finding_id, "web", finding_id, "", finding_id
    # No target and no candidate finding: the tool action (resource read,
    # knowledge retrieval, handoff preparation, ...) is not bound to a test
    # channel.  Keep one stable Host-run channel when the run is known, and
    # otherwise report the empty channel id so the caller skips projection
    # instead of minting a channel per internal runtime task id.
    if host_run_id:
        return host_run_id, "host", "", "", ""
    return "", "host", "", "", ""


def _channel_identity_from_verdict(
    verdict: dict[str, Any],
    *,
    host_run_id: str,
) -> tuple[str, Literal["web", "host"], str, str, str]:
    finding_id = str(verdict.get("channel_finding_id") or verdict.get("finding_id") or "").strip()
    target = str(verdict.get("channel_url") or verdict.get("url") or "").strip()
    if target:
        channel_id = target.strip().lower()
        return channel_id, "web", target, target, finding_id
    if finding_id:
        return finding_id, "web", finding_id, "", finding_id
    if host_run_id:
        return host_run_id, "host", "", "", ""
    return "", "host", "", "", ""


def _attempt_status_for_envelope(envelope: dict[str, Any]) -> Literal["completed", "failed", "suppressed", "skipped", "waiting_user", "waiting_agent"]:
    status = str(envelope.get("status") or "completed").strip().lower()
    if status in {"failed", "suppressed", "skipped", "waiting_user", "waiting_agent"}:
        return status  # type: ignore[return-value]
    return "completed"


def _correlation_group_for_target(target: str) -> str:
    """Group channels that likely share a host, WAF or auth boundary.

    Correlation groups let the planner solve a shared blocker once (e.g. a
    WAF challenge covering 30 URLs) instead of burning per-channel budgets
    independently.
    """

    text = str(target or "").strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        try:
            from urllib.parse import urlparse

            hostname = urlparse(text).hostname or ""
            return hostname.lower()
        except ValueError:
            return ""
    if "/" in text:
        text = text.split("/", 1)[0]
    if ":" in text and text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.lower()


def _channel_value_score(entry: ChannelEntry) -> float:
    """Expected value of investing another attempt in this channel.

    Combines evidence confidence, resolved-success history and a mild
    exploration bonus for young channels, discounted by how many attempts the
    channel already consumed.  This is the exploration/exploitation score used
    for cross-channel prioritization.
    """

    attempt_count = len(entry.attempts)
    if entry.verdict in {"confirmed", "refuted"}:
        return 0.0
    evidence = entry.difficulty.evidence_confidence
    success = entry.difficulty.historical_success
    exploration_bonus = 0.2 if attempt_count == 0 else 0.0
    discount = max(1.0, attempt_count / 4.0)
    return round((evidence * (0.4 + 0.6 * success) + exploration_bonus) / discount, 3)


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value or default)
    except (TypeError, ValueError):
        return default


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CHANNEL_JOURNAL_SCHEMA_VERSION
    entries: tuple[ChannelEntry, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
