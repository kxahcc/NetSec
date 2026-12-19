from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.channel_journal import (  # noqa: E402
    ChannelAttempt,
    ChannelEntry,
    ChannelJournalStore,
    host_target_channel_entries,
    journal_summary_payload,
    merge_channel_entries,
    obligation_channel_entries,
)
from netsec_control_plane.obligations import (  # noqa: E402
    ObligationKey,
    ObligationLedger,
    ObligationRecord,
)


def test_channel_journal_store_roundtrip_and_difficulty(tmp_path: Path) -> None:
    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    entry = store.ensure(
        "eng-1",
        channel_id="https://app.example.test/login",
        kind="web",
        label="login form",
        target="https://app.example.test/login",
        finding_id="candidate:login",
    )
    assert entry.verdict == "unresolved"
    assert entry.difficulty.tractability == "unknown"

    store.append_attempt(
        "eng-1",
        entry.channel_id,
        ChannelAttempt(
            attempt_id="attempt_1",
            turn_index=1,
            tool_id="curl_http_probe",
            status="failed",
            failure_category="waf_blocked",
            summary="blocked by WAF challenge",
        ),
    )
    store.append_attempt(
        "eng-1",
        entry.channel_id,
        ChannelAttempt(
            attempt_id="attempt_2",
            turn_index=2,
            tool_id="sqlmap_safe_probe",
            status="completed",
            evidence_ref_ids=("ev:1", "ev:2", "ev:3"),
        ),
    )
    store.set_next_action(
        "eng-1",
        entry.channel_id,
        "run authenticated IDOR check",
    )

    listed = store.list("eng-1")
    assert len(listed) == 1
    updated = listed[0]
    assert updated.status == "in_progress"
    assert updated.verdict == "unresolved"
    assert updated.next_action == "run authenticated IDOR check"
    assert len(updated.attempts) == 2
    assert updated.evidence_ref_ids == ("ev:1", "ev:2", "ev:3")
    assert updated.dominant_failure_mode == "waf_blocked"
    assert updated.failure_modes == {"waf_blocked": 1}
    assert updated.correlation_group == "app.example.test"
    assert updated.difficulty.evidence_confidence > 0.0
    assert updated.difficulty.historical_success == 0.5
    assert updated.difficulty.tractability == "high"


def test_host_target_state_projects_real_hypotheses_and_attempts() -> None:
    state = SimpleNamespace(
        engagement_id="eng-host",
        terminal_status="failed",
        hypotheses=(
            {
                "id": "hyp-sqli",
                "claim": "The id parameter is injectable",
                "claim_class": "sqli",
                "target": "http://target.test/item?id=1",
                "status": "testing",
                "evidence_refs": ["ev-pair"],
            },
        ),
        obligations={
            "obligation:hypothesis:hyp-sqli": {
                "id": "obligation:hypothesis:hyp-sqli",
                "claim": "The id parameter is injectable",
                "claim_class": "sqli",
                "target": "http://target.test/item?id=1",
                "status": "testing",
                "evidence_refs": ["ev-pair"],
            }
        },
        recent_results=(
            {
                "call_id": "call-1",
                "turn_index": 4,
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "differential response",
                "evidence_refs": ["ev-pair"],
                "envelope_id": "env-1",
                "duration_ms": 23,
            },
        ),
    )

    entries = host_target_channel_entries(
        state,
        host_run_id="host-1",
        run_status="failed",
    )

    assert len(entries) == 1
    entry = entries[0]
    assert entry.channel_id == "obligation:hypothesis:hyp-sqli"
    assert entry.verdict == "deferred"
    assert entry.status == "deferred"
    assert entry.evidence_ref_ids == ("ev-pair",)
    assert len(entry.attempts) == 1
    assert entry.attempts[0].status == "completed"


def test_typed_host_state_overrides_a_stale_journal_row(tmp_path: Path) -> None:
    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    store.ensure(
        "eng-host",
        channel_id="obligation:hypothesis:hyp-sqli",
        kind="host",
        target="http://target.test/item?id=1",
    )
    stale = store.list("eng-host")
    state = SimpleNamespace(
        engagement_id="eng-host",
        terminal_status="failed",
        hypotheses=(),
        obligations={
            "obligation:hypothesis:hyp-sqli": {
                "id": "obligation:hypothesis:hyp-sqli",
                "claim": "The id parameter is injectable",
                "claim_class": "sqli",
                "target": "http://target.test/item?id=1",
                "status": "testing",
            }
        },
        recent_results=(),
    )
    projected = host_target_channel_entries(
        state,
        host_run_id="host-1",
        run_status="failed",
    )

    merged = merge_channel_entries(stale, projected)

    assert len(merged) == 1
    assert merged[0].status == "deferred"
    assert merged[0].verdict == "deferred"


def test_channel_journal_projects_tool_loop_turn_idempotently(tmp_path: Path) -> None:
    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    envelope = {
        "envelope_id": "env-abc",
        "tool_id": "curl_http_probe",
        "status": "completed",
        "summary": "200 OK, tech fingerprint detected",
        "failure_category": "",
        "request_arguments": {"url": "https://app.example.test/api/login"},
        "evidence_refs": [{"evidence_id": "ev:10"}],
    }
    metadata = {
        "host_run_id": "hr-1",
        "web_assessment_candidate": {
            "channel_verdicts": [
                {
                    "channel_finding_id": "candidate:api",
                    "channel_url": "https://app.example.test/api/login",
                    "verdict": "confirmed",
                    "summary": "parameter id is injectable",
                    "evidence_refs": ["ev:10"],
                    "next_action": "escalate to PoC",
                }
            ]
        },
    }
    touched = store.project_tool_loop_turn(
        "eng-1",
        task={"task_id": "task-1", "host_run_id": "hr-1"},
        metadata=metadata,
        tool_result_envelopes=(envelope,),
        evidence_ref_ids=("ev:10",),
        turn_index=3,
        status="running",
        summary="probe executed",
    )
    assert len(touched) == 1
    entry = store.get("eng-1", "https://app.example.test/api/login")
    assert entry is not None
    assert entry.kind == "web"
    # Model-authored channel_verdicts are not a verdict authority: the journal
    # records the tool attempt, while the Judge/canonical ledger owns status.
    assert entry.verdict == "unresolved"
    assert entry.status == "in_progress"
    assert len(entry.attempts) == 1
    assert entry.next_action == ""

    # Replaying the same turn must not duplicate attempts or evidence.
    store.project_tool_loop_turn(
        "eng-1",
        task={"task_id": "task-1", "host_run_id": "hr-1"},
        metadata=metadata,
        tool_result_envelopes=(envelope,),
        evidence_ref_ids=("ev:10",),
        turn_index=3,
        status="running",
        summary="probe executed",
    )
    entry = store.get("eng-1", "https://app.example.test/api/login")
    assert entry is not None and len(entry.attempts) == 1


def test_a_tool_loop_turn_does_not_invent_a_channel_next_action(tmp_path: Path) -> None:
    """The run's bookkeeping note is not the channel's next step.

    Measured on a real run (r25, 2026-09-21): every one of sixteen channels carried
    "携带压缩后的观测结果继续 LLM 工具循环。" -- the sentence the runner writes on
    each tool-loop turn -- because the projection stamped the turn's own
    ``next_action`` onto every channel it touched.  A per-channel field reading the
    same run-level sentence on every row tells the operator nothing about the
    channel, and the sentence was frozen in whatever language the run used.

    What a channel's next action is comes from the model's verdict for that channel
    (or from an operator's own note); with neither, the channel has none.
    """

    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    envelope = {
        "envelope_id": "env-abc",
        "tool_id": "curl_http_probe",
        "status": "completed",
        "summary": "200 OK",
        "request_arguments": {"url": "https://app.example.test/api/login"},
    }
    touched = store.project_tool_loop_turn(
        "eng-1",
        task={"task_id": "task-1", "host_run_id": "hr-1"},
        metadata={"host_run_id": "hr-1"},
        tool_result_envelopes=(envelope,),
        turn_index=1,
        status="running",
        summary="loop",
    )
    assert len(touched) == 1
    entry = store.get("eng-1", "https://app.example.test/api/login")
    assert entry is not None
    assert len(entry.attempts) == 1
    assert entry.next_action == ""


def test_a_channel_entry_carries_its_attempts_and_no_separate_count(tmp_path: Path) -> None:
    """One source for "how many attempts": the rows themselves.

    The list route serializes the journal entry, and the console counts the attempts in it.
    The channel card read an `attempt_count` field the entry never had (only the ranked
    summary block computes one), so every channel read "尝试 0 次" while the journal held real
    attempts -- measured on r25 (2026-09-21): 5, 1, 1, ... across sixteen channels, all shown
    as 0.  A second count field is what made that misreading possible, so this pins the shape
    rather than leaving the next reader to guess which of the two is real.
    """

    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    store.ensure("eng-1", channel_id="https://app.example.test/login", kind="web")
    for index in range(2):
        store.append_attempt(
            "eng-1",
            "https://app.example.test/login",
            ChannelAttempt(
                attempt_id=f"attempt-{index}",
                turn_index=index,
                tool_id="curl_http_probe",
                status="completed",
                summary="200 OK",
            ),
        )
    entry = store.get("eng-1", "https://app.example.test/login")
    assert entry is not None
    payload = entry.model_dump(mode="json")
    assert len(payload["attempts"]) == 2
    assert "attempt_count" not in payload

    store.project_tool_loop_turn(
        "eng-1",
        task={"task_id": "task-1", "host_run_id": "hr-1"},
        metadata={
            "host_run_id": "hr-1",
            "web_assessment_candidate": {
                "channel_verdicts": [
                    {
                        "channel_url": "https://app.example.test/api/login",
                        "verdict": "unresolved",
                        "next_action": "replay with an authenticated session",
                    }
                ]
            },
        },
        tool_result_envelopes=(),
        turn_index=2,
        status="running",
        summary="loop",
    )
    # A verdict-only projection cannot mint a channel or change a verdict. The
    # canonical obligation ledger creates channel identities; this store only
    # holds real tool attempts and explicit operator steering.
    assert store.get("eng-1", "https://app.example.test/api/login") is None


def test_obligation_channel_projection_is_the_single_verdict_authority() -> None:
    key = ObligationKey.build(
        domain="web",
        unit_kind="input",
        claim_class="sqli",
        endpoint="https://app.example.test/item",
        method="GET",
        location="query",
        name="id",
    )
    obligation_id = "obligation:web:input:https://app.example.test/item:GET:query:id:sqli"
    ledger = ObligationLedger(
        records={
            obligation_id: ObligationRecord(
                obligation_id=obligation_id,
                key=key,
                status="accepted",
                evidence_refs=("ev-readback",),
            )
        }
    )
    history = ChannelEntry(
        channel_id=obligation_id,
        engagement_id="eng-1",
        kind="web",
        target="https://app.example.test/item",
        attempts=(
            ChannelAttempt(
                attempt_id="attempt-1",
                tool_id="sqlmap_safe_probe",
                status="completed",
                evidence_ref_ids=("ev-readback",),
            ),
        ),
    )

    entries = obligation_channel_entries(
        ledger,
        engagement_id="eng-1",
        attempt_history=(history,),
    )

    assert len(entries) == 1
    assert entries[0].channel_id == obligation_id
    assert entries[0].status == "validated"
    assert entries[0].verdict == "confirmed"
    assert entries[0].evidence_ref_ids == ("ev-readback",)
    assert len(entries[0].attempts) == 1


def test_channel_journal_prune_drops_deleted_engagements_only(tmp_path: Path) -> None:
    """The journal is rewritten in full on every mutation, so rows for deleted
    engagements are pure overhead for later runs; prune keeps live rows."""

    path = tmp_path / "channel-journal.json"
    store = ChannelJournalStore(path)
    store.ensure("eng-live", channel_id="https://app.example.test/a", kind="web", target="https://app.example.test/a")
    store.ensure("eng-deleted", channel_id="https://app.example.test/b", kind="web", target="https://app.example.test/b")
    before = path.stat().st_size

    result = store.prune({"eng-live"})

    assert result == {"removed_entries": 1, "kept_entries": 1, "removed_engagements": 1}
    assert [entry.engagement_id for entry in store.list("eng-live")] == ["eng-live"]
    assert store.list("eng-deleted") == ()
    assert path.stat().st_size < before

    # Idempotent: a second prune with the same keep set is a no-op.
    assert store.prune({"eng-live"}) == {"removed_entries": 0, "kept_entries": 1, "removed_engagements": 0}


def test_channel_journal_does_not_mint_channels_from_internal_task_ids(tmp_path: Path) -> None:
    """Unbound runtime actions must not become test channels.

    A tool-loop envelope without a target URL or candidate finding is worker
    bookkeeping (resource read, knowledge retrieval, handoff preparation ...).
    Projecting it under the internal runtime task id used to create phantom
    channels that leaked internal identifiers into the deep-test board and the
    worker prompt; the projection now skips it, or attaches it to the single
    Host-run channel when that run is known.
    """

    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    unbound = {
        "envelope_id": "env-1",
        "tool_id": "resource_read",
        "status": "completed",
        "summary": "read evidence resource",
        "request_arguments": {},
    }
    assert (
        store.project_tool_loop_turn(
            "eng-1",
            task={
                "task_id": "operator.web_asset_intelligence.skill_loader.Recommend_Web_Asset_Skills.abc123",
                "host_run_id": "",
            },
            metadata={},
            tool_result_envelopes=(unbound,),
            turn_index=1,
            status="running",
            summary="loop",
        )
        == ()
    )
    assert store.list("eng-1") == ()

    touched = store.project_tool_loop_turn(
        "eng-1",
        task={"task_id": "host-task-1", "host_run_id": "hr-1"},
        metadata={"host_run_id": "hr-1"},
        tool_result_envelopes=(unbound,),
        turn_index=2,
        status="running",
        summary="loop",
    )
    assert [entry.channel_id for entry in touched] == ["hr-1"]
    assert touched[0].kind == "host"
    assert touched[0].target == ""


def test_channel_journal_difficulty_marks_intractable_after_budget_exhausted(tmp_path: Path) -> None:
    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    entry = store.ensure("eng-1", channel_id="10.0.0.5:445", kind="host")
    for index in range(1, 17):
        store.append_attempt(
            "eng-1",
            entry.channel_id,
            ChannelAttempt(
                attempt_id=f"attempt-{index}",
                turn_index=index,
                tool_id="smb_probe",
                status="failed",
                failure_category="timeout",
                summary="no response",
            ),
        )
    updated = store.get("eng-1", entry.channel_id)
    assert updated is not None
    assert updated.difficulty.attempt_count == 16
    assert updated.difficulty.horizon_remaining == 0.0
    assert updated.difficulty.tractability == "intractable"


def test_channel_journal_context_load_uses_attempts_for_projected_channels(tmp_path: Path) -> None:
    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    entry = store.ensure("eng-1", channel_id="https://app.example.test/", kind="web")
    for index in range(1, 11):
        store.append_attempt(
            "eng-1",
            entry.channel_id,
            ChannelAttempt(
                attempt_id=f"projected-{index}",
                turn_index=0,
                tool_id="http_intruder",
                status="completed",
                summary="payload evaluated",
            ),
        )
    updated = store.get("eng-1", entry.channel_id)
    assert updated is not None
    assert updated.difficulty.context_load > 0.0


def test_journal_summary_payload_has_shared_blockers_and_priority(tmp_path: Path) -> None:
    store = ChannelJournalStore(tmp_path / "channel-journal.json")
    store.ensure(
        "eng-1",
        channel_id="https://app.example.test/",
        kind="web",
        label="root",
        target="https://app.example.test/",
    )
    store.ensure(
        "eng-1",
        channel_id="https://app.example.test/api",
        kind="web",
        label="api",
        target="https://app.example.test/api",
    )
    store.append_attempt(
        "eng-1",
        "https://app.example.test/",
        ChannelAttempt(
            attempt_id="attempt-root",
            turn_index=1,
            tool_id="curl_http_probe",
            status="failed",
            failure_category="waf_blocked",
            summary="challenge",
        ),
    )
    store.append_attempt(
        "eng-1",
        "https://app.example.test/api",
        ChannelAttempt(
            attempt_id="attempt-api",
            turn_index=2,
            tool_id="curl_http_probe",
            status="completed",
            summary="200 OK with API metadata",
            evidence_ref_ids=("ev:10",),
        ),
    )
    summary = journal_summary_payload(
        store.list("eng-1"),
        skill_catalog={"waf": ("waf-challenge-handling",)},
    )
    assert summary["count"] == 2
    assert summary["shared_blockers"] == (
        {
            "failure_mode": "waf_blocked",
            "channel_count": 1,
            "attempt_count": 1,
        },
    )
    priority = summary["priority_channels"]
    assert len(priority) == 2
    assert priority[0]["channel_id"] == "https://app.example.test/api"
    assert priority[0]["value_score"] > 0.0
    assert summary["entries"][0]["dominant_failure_mode"] == "waf_blocked"
    assert summary["entries"][0]["recommended_skills"] == ["waf-challenge-handling"]
    assert "attempts" not in summary["entries"][0]
