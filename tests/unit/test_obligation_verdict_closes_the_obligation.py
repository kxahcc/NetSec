"""An obligation closes through a verdict, and a missing verdict is still a state.

Why this test exists (measured on the 2026-09-18 controlled run, engagement
``eng_probe_20260918_switch_s16``): the obligation graph drove real work -- 86
obligations with real classes -- but *nothing* reached a terminal state.  The same
obligation collected 40 experiments, the log repeated
``[daemon] idle-advance ...: non-terminal ['running']``, and the run's own audit read
``hypotheses total=35 open=35 never_tested=35`` with every gap spelled
``{"missing": "verdict"}``.  The reason was structural: the ``prove`` role recorded
what the run saw, but the ``verify`` role still served the legacy evidence-level
judge, which judges *evidence rows* -- never an obligation's (unit x class) identity.
So no obligation ever closed and the graph re-proved it forever.

These tests pin the property that makes the loop terminate: the verdict this role
writes is adopted by the obligation ledger, and a verdict nobody could give becomes
an explicit terminal gap instead of an endless re-ask.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_framework_bridge import (  # noqa: E402
    _experiments_for_obligation,
    _record_obligation_verdict,
    _verdict_attempts_by_obligation,
    _verdict_from_model,
)
from netsec_control_plane.judgement_ledger import (  # noqa: E402
    ledger_from_events as judgement_ledger_from_events,
)
from netsec_control_plane.obligation_runtime import merge_ledgers  # noqa: E402
from netsec_control_plane.obligations import (  # noqa: E402
    ObligationKey,
    ObligationLedger,
    obligations_from_judgements,
)
from netsec_control_plane.judgement_ledger import (  # noqa: E402
    CLAIM_KIND_FINDING,
    STATUS_NOT_ATTEMPTED,
    JudgementLedger,
    JudgementRecord,
)

UNIT = "http://192.168.78.1:9100/vulnerabilities/exec"
EVIDENCE_REF = (
    "netsec://obligation-experiment/obligation:web:endpoint:x::::command_execution/1"
)

REGISTRATION_SOURCE = "agent_runtime.tool_loop_turn_recorded:channel_registration"
JUDGE_SOURCE = "agent_runtime.worker_reported:judge_node_verdicts"


def _claim(claim_id: str, *, source: str, status: str) -> JudgementRecord:
    return JudgementRecord(
        claim_id=claim_id,
        claim_kind=CLAIM_KIND_FINDING,
        claim_class="sqli",
        target=UNIT,
        status=status,
        evidence_refs=(),
        missing=("platform_judgement",),
        source=source,
    )


def test_a_registration_is_not_a_verdict_so_the_obligation_stays_open() -> None:
    """An opened channel nobody judged must not read as a terminal obligation.

    Measured on eng_accept_20260917_dvwa_full_r22: 7 finding claims carried
    ``source=...:channel_registration`` with ``missing=[platform_judgement]``,
    they *did* form obligations, and the run still reported
    ``open_obligation_count = 0`` -- so the loop had no work to do and nothing was
    ever judged, while the report said "0 confirmed" with no reason.
    """

    ledger = obligations_from_judgements(
        JudgementLedger(
            records={
                "cand:sqli": _claim(
                    "cand:sqli", source=REGISTRATION_SOURCE, status=STATUS_NOT_ATTEMPTED
                )
            }
        )
    )

    assert len(ledger.records) == 1, "the registration still has to form an obligation"
    record = next(iter(ledger.records.values()))
    assert record.terminal is False
    assert ledger.summarize()["open_obligation_count"] == 1
    # The gap keeps the ledger's own reason rather than becoming a bare "pending".
    assert "platform_judgement" in record.missing


def test_a_judge_written_not_attempted_still_closes_the_obligation() -> None:
    """Non-vacuous: the rule keys on *who wrote it*, not on the status alone."""

    ledger = obligations_from_judgements(
        JudgementLedger(
            records={
                "cand:sqli": _claim(
                    "cand:sqli", source=JUDGE_SOURCE, status=STATUS_NOT_ATTEMPTED
                )
            }
        )
    )

    record = next(iter(ledger.records.values()))
    assert record.terminal is True
    assert ledger.summarize()["open_obligation_count"] == 0


class _Store:
    """The two methods the bridge uses: append an event, list the run's events."""

    def __init__(self) -> None:
        self.events: list[dict[str, object]] = []

    def append_event(
        self,
        engagement_id: str,
        *,
        event_type: str,
        actor: str = "",
        payload: object = None,
        run_id: str = "",
        mission_id: str | None = None,
        conversation_id: str | None = None,
        graph_run_id: str | None = None,
        evidence_refs: object = (),
    ) -> None:
        self.events.append(
            {
                "engagement_id": engagement_id,
                "event_type": event_type,
                "actor": actor,
                "run_id": run_id,
                "mission_id": mission_id,
                "conversation_id": conversation_id,
                "graph_run_id": graph_run_id,
                "payload": payload or {},
                "evidence_refs": evidence_refs,
                "created_at": "2026-09-18T00:00:00Z",
            }
        )

    def list_events(self, engagement_id: str) -> list[dict[str, object]]:
        return list(self.events)


def _obligation_ledger() -> ObligationLedger:
    """The hypothesis-origin obligation the probe kept re-proving."""

    key = ObligationKey.build(
        domain="web",
        unit_kind="endpoint",
        claim_class="command_execution",
        endpoint=UNIT,
    )
    return ObligationLedger.from_items(
        [
            {
                "key": key,
                "origin": "hypothesis",
                "created_from": "hypothesis:derived:3bce3c85e124dfa9",
                "status": "pending",
                "missing": ["verdict"],
            }
        ]
    )


def _merged(store: _Store, ledger: ObligationLedger) -> ObligationLedger:
    return merge_ledgers(
        ledger,
        obligations_from_judgements(judgement_ledger_from_events(store.list_events("eng"))),
    )


def test_a_verdict_closes_the_obligation_it_names() -> None:
    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))

    # Without the verdict the obligation is open -- the exact state the run was stuck in.
    before = _merged(store, ledger).records[record.obligation_id]
    assert before.terminal is False
    assert before.status == "pending"

    _record_obligation_verdict(
        store=store,
        engagement_id="eng",
        record=record,
        experiments=[{"evidence_ref": EVIDENCE_REF}],
        verdict={
            "decided_by": "model",
            "status": "refuted",
            "reason": "the marker never appears; the shell echoes it back as a literal hostname",
            "evidence_shape": "counterexample",
            "evidence_refs": [EVIDENCE_REF],
            "counterexample": {
                "description": "the same page renders for '' and for the marker argument"
            },
            "missing": [],
        },
        actor="test",
    )

    merged = _merged(store, ledger)
    after = merged.records[record.obligation_id]
    assert after.terminal is True
    assert after.status == "refuted"
    assert after.evidence_refs == (EVIDENCE_REF,)
    assert merged.open_records() == (), "a decided obligation is no longer on the table"


def test_a_missing_verdict_is_a_named_gap_and_not_a_verdict() -> None:
    """The platform records that nobody decided; it never fills the decision in."""

    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))

    verdict = _verdict_from_model(None, record, [{"evidence_ref": EVIDENCE_REF}])
    assert verdict["status"] == ""
    assert verdict["decided_by"] == "platform"

    written = _record_obligation_verdict(
        store=store,
        engagement_id="eng",
        record=record,
        experiments=[{"evidence_ref": EVIDENCE_REF}],
        verdict=verdict,
        actor="test",
    )
    assert written["status"] == "inconclusive"
    assert written["decided_by"] == "platform"

    after = _merged(store, ledger).records[record.obligation_id]
    assert after.status == "inconclusive"
    assert "verdict_absent" in after.missing
    assert after.reason, "an unanswered verdict always has a ground"
    # An attempt that produced no verdict is not the end of the obligation.  The
    # design gives each obligation three attempts and only the write that spends
    # the budget is final; before that marker the loop asks again, handing the
    # model its own previous answer instead of the same blind question.  Measured
    # on eng_probe_20260918_s18 and eng_accept_20260917_dvwa_full_r22: every
    # unsettled obligation was terminal at one or two attempts and
    # ``verdict_retry_budget_exhausted`` never appeared once.
    assert after.terminal is False


def test_the_budget_marker_is_what_makes_an_unsettled_obligation_final() -> None:
    """Non-vacuous: the same shape *is* terminal once the budget is spent."""

    from netsec_control_plane.agent_framework_bridge import _record_obligation_verdict

    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))

    _record_obligation_verdict(
        store=store,
        engagement_id="eng",
        record=record,
        experiments=[{"evidence_ref": EVIDENCE_REF}],
        verdict={
            "decided_by": "platform",
            "status": "inconclusive",
            "reason": "three attempts, no settling answer",
            "missing": ["counterexample", "verdict_retry_budget_exhausted"],
            "evidence_refs": [EVIDENCE_REF],
        },
        actor="test",
    )

    after = _merged(store, ledger).records[record.obligation_id]
    assert after.status == "inconclusive"
    assert after.terminal is True
    assert _merged(store, ledger).open_records() == ()


def test_a_later_source_does_not_close_the_retry_window() -> None:
    """Non-vacuous: only a budget-spent write may end the window.

    The obligation ledger is a union of sources (enumeration, judgements,
    hypotheses, intel).  A source that merely describes the same unit x class
    arrives after the verdict and must not quietly make it final -- that is how
    the loop's second and third attempts disappeared in practice.
    """

    from netsec_control_plane.obligations import (
        ObligationKey,
        ObligationRecord,
        merge_records,
        obligation_id,
        STATUS_INCONCLUSIVE,
    )

    key = ObligationKey.build(
        domain="web",
        unit_kind="endpoint",
        claim_class="sqli",
        endpoint=UNIT,
    )
    unsettled = ObligationRecord(
        obligation_id=obligation_id(key),
        key=key,
        status=STATUS_INCONCLUSIVE,
        retry_open=True,
        missing=("counterexample",),
    )
    later_source = ObligationRecord(
        obligation_id=obligation_id(key),
        key=key,
        status=STATUS_INCONCLUSIVE,
        missing=("no request has been made to this unit",),
        origin="hypothesis",
    )

    combined = merge_records(unsettled, later_source)
    assert combined.retry_open is True
    assert combined.terminal is False

    # The budget-spent write clears it...
    spent = ObligationRecord(
        obligation_id=obligation_id(key),
        key=key,
        status=STATUS_INCONCLUSIVE,
        missing=("counterexample", "verdict_retry_budget_exhausted"),
    )
    assert merge_records(combined, spent).terminal is True
    # ...and no later description may revive it.
    assert merge_records(spent, later_source).terminal is True


def test_a_refutation_without_its_counterexample_stays_in_the_retry_window() -> None:
    """The downgrade is a request for the missing half, not a conclusion.

    ``refuted`` without a counterexample lands as ``inconclusive`` (not-reproduced
    is not refutation).  Measured on eng_probe_20260918_s18: three of the loop's
    own verdicts had exactly that shape, became terminal on the spot, and the model
    was never asked for the half that would have settled them -- which is the
    "judged, but no counterexample" half of the r22 reading.
    """

    from netsec_control_plane.judgement_ledger import (
        CLAIM_KIND_FINDING,
        STATUS_REFUTED,
        JudgementLedger,
        JudgementRecord,
    )

    ledger = obligations_from_judgements(
        JudgementLedger(
            records={
                "obligation:web:endpoint:x::::sqli": JudgementRecord(
                    claim_id="obligation:web:endpoint:x::::sqli",
                    claim_kind=CLAIM_KIND_FINDING,
                    claim_class="sqli",
                    target=UNIT,
                    status=STATUS_REFUTED,
                    evidence_refs=(EVIDENCE_REF,),
                    counterexample=None,
                    source="agent_runtime.evidence_judgement_recorded:event",
                )
            }
        )
    )

    record = next(iter(ledger.records.values()))
    assert record.status == "inconclusive", "the downgrade itself is the design"
    assert record.terminal is False
    assert ledger.summarize()["open_obligation_count"] == 1


def test_verdict_attempts_are_counted_per_obligation() -> None:
    """The backstop that stops the loop has to be able to see the attempts."""

    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))
    answer = {
        "decided_by": "model",
        "status": "inconclusive",
        "reason": "no authenticated session yet",
        "missing": ["authenticated_variant"],
        "evidence_refs": [EVIDENCE_REF],
    }
    for _ in range(2):
        _record_obligation_verdict(
            store=store,
            engagement_id="eng",
            record=record,
            experiments=[{"evidence_ref": EVIDENCE_REF}],
            verdict=answer,
            actor="test",
        )

    attempts = _verdict_attempts_by_obligation(store.list_events("eng"))
    assert attempts == {record.obligation_id: 2}

    # A claim id that was prefixed twice still counts against the obligation it names:
    # the bound has to hold for what earlier runs already wrote, not only for new rows.
    legacy = [
        {
            "event_type": "agent_runtime.evidence_judgement_recorded",
            "payload": {
                "evidence_judgements": [{"claim_id": f"obligation:{record.obligation_id}"}]
            },
            "created_at": "2026-09-18T00:00:00Z",
        }
    ]
    assert _verdict_attempts_by_obligation(legacy) == {record.obligation_id: 1}


def test_experiments_are_matched_to_the_obligation_they_were_run_for() -> None:
    """33 of the probe's 40 experiments belonged to one obligation; none to the rest."""

    events = [
        {
            "event_type": "agent_runtime.obligation_experiment",
            "payload": {
                "obligation_id": "obligation:a",
                "evidence_refs": ["netsec://obligation-experiment/a/1"],
                "plan": {"method": "POST", "url": UNIT},
                "observation": {"ok": True, "status": 200},
            },
            "created_at": "2026-09-18T00:00:00Z",
        },
        {
            "event_type": "agent_runtime.obligation_experiment",
            "payload": {
                "obligation_id": "obligation:b",
                "evidence_refs": ["netsec://obligation-experiment/b/1"],
                "plan": {"method": "GET", "url": UNIT},
                "observation": {"ok": True, "status": 404},
            },
            "created_at": "2026-09-18T00:00:01Z",
        },
    ]

    matched = _experiments_for_obligation(events, "obligation:a")
    assert [entry["evidence_ref"] for entry in matched] == [
        "netsec://obligation-experiment/a/1"
    ]
    assert matched[0]["plan"]["method"] == "POST"


def test_a_second_attempt_is_handed_the_first_verdict_and_why_it_did_not_settle() -> None:
    """s17 (2026-09-18): 20 of 51 verdicts were the platform closing a spent obligation.

    Each attempt was asked blind, so the same question came back with the same answer and
    the retry cap did the deciding.  A retry that carries the previous verdict and the
    named gap is a second look instead of a resubmission.
    """

    from netsec_control_plane.agent_framework_bridge import (
        _previous_verdict_for_obligation,
    )

    record = next(iter(_obligation_ledger().records.values()))
    events = [
        {
            "event_type": "agent_runtime.evidence_judgement_recorded",
            "payload": {
                "evidence_judgements": [
                    {
                        "claim_id": record.obligation_id,
                        "class": "command_execution",
                        "status": "inconclusive",
                        "reason": "the response is the login form, not the unit's answer",
                        "missing": ["authenticated_variant"],
                        "evidence_refs": [EVIDENCE_REF],
                    }
                ]
            },
            "created_at": "2026-09-18T00:00:00Z",
        }
    ]

    previous = _previous_verdict_for_obligation(events, record.obligation_id)
    assert previous["status"] == "inconclusive"
    assert previous["missing"] == ["authenticated_variant"]
    assert "login form" in previous["reason"]
    # The ids are matched through the same reader that counts the attempts, so a verdict
    # written before the identity spelling was fixed is still found.
    doubled = [
        {
            "event_type": "agent_runtime.evidence_judgement_recorded",
            "payload": {
                "evidence_judgements": [
                    {"claim_id": f"obligation:{record.obligation_id}", "status": "refuted"}
                ]
            },
            "created_at": "2026-09-18T00:00:00Z",
        }
    ]
    assert _previous_verdict_for_obligation(doubled, record.obligation_id)["status"] == "refuted"
    assert _previous_verdict_for_obligation([], record.obligation_id) == {}


def test_a_verdict_is_not_recorded_while_the_obligations_lane_is_still_running() -> None:
    """C66: the proof lane is the proof; a verdict must not close an obligation mid-lane.

    ``prove`` enters a disposal lane for a web obligation when the model's own experiment
    cannot be run, returns ``deferred``, and records the lane's host runs in the state --
    and the graph's ``prove -> verify`` edge is unconditional, so ``verify`` runs in the
    same generation.  With no experiment recorded yet, the honest-looking answer is
    ``not_attempted`` ("no observation speaks to this obligation"), which would mark the
    obligation terminal *while the lane is still proving it*.

    The old compiler had a guard for this shape (a node did not advance while its service
    handler was pending); the obligation graph has to say it itself.
    """

    from types import SimpleNamespace

    from netsec_control_plane.agent_framework_bridge import _verify_one_obligation

    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))
    lane_state = SimpleNamespace(
        metadata={
            "obligation_lane": {
                "obligation_id": record.obligation_id,
                "domain": "web",
                "lane": "web_app",
                "host_run_ids": ["host-run-1"],
            }
        }
    )

    reading = _verify_one_obligation(
        store=store,
        engagement_id="eng",
        ledger=ledger,
        global_state=lane_state,
        verdict_hook=None,
        actor="test",
    )

    assert reading["recorded"] == 0
    assert reading["reason"] == "proof_in_flight"
    assert store.events == [], "the lane's obligation must stay open"


def test_the_same_answer_twice_is_recorded_once_but_still_spends_an_attempt() -> None:
    """The wiring, not just the comparison: two passes, one judgement row.

    The repeat is still an attempt.  Leaving it uncounted is what made an obligation
    whose observations stopped changing unclosable -- r25 (2026-09-20): 10 of its 13
    graph advances ended at ``decide`` with ``node_runs=8`` and nothing decided, until the
    node budget cut the graph off.
    """

    from types import SimpleNamespace

    from netsec_control_plane.agent_framework_bridge import _verify_one_obligation

    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))
    store.events.append(
        {
            "event_type": "agent_runtime.obligation_experiment",
            "payload": {
                "obligation_id": record.obligation_id,
                "evidence_refs": ["netsec://obligation-experiment/x/1"],
                "plan": {"method": "POST", "url": UNIT},
                "observation": {"ok": True, "status": 200},
            },
            "created_at": "2026-09-19T00:00:00Z",
        }
    )
    answer = {"status": "inconclusive", "missing": ["counterexample"], "reason": "same look"}
    hook = lambda *_args: dict(answer)  # noqa: E731 - a fixed model answer, by design

    first = _verify_one_obligation(
        store=store, engagement_id="eng", ledger=ledger,
        global_state=SimpleNamespace(metadata={}), verdict_hook=hook, actor="test",
    )
    second = _verify_one_obligation(
        store=store, engagement_id="eng", ledger=ledger,
        global_state=SimpleNamespace(metadata={}), verdict_hook=hook, actor="test",
    )

    assert first["recorded"] == 1
    assert second["recorded"] == 0 and second["reason"] == "verdict_unchanged"
    written = [e for e in store.events if e["event_type"] == "agent_runtime.evidence_judgement_recorded"]
    assert len(written) == 1, "the same answer must not be written twice"
    repeats = [
        e for e in store.events if e["event_type"] == "agent_runtime.obligation_verdict_repeated"
    ]
    assert len(repeats) == 1, "the repeat has to be visible to the attempt budget"
    assert repeats[0]["payload"]["obligation_id"] == record.obligation_id


def test_a_repeated_answer_still_reaches_the_close_out() -> None:
    """Three attempts, then the pass that writes the terminal gap.

    Without the repeat counting, the budget never fills and the loop has no exit for an
    obligation whose observations stopped changing.
    """

    from types import SimpleNamespace

    from netsec_control_plane.agent_framework_bridge import _verify_one_obligation

    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))
    store.events.append(
        {
            "event_type": "agent_runtime.obligation_experiment",
            "payload": {
                "obligation_id": record.obligation_id,
                "evidence_refs": ["netsec://obligation-experiment/x/1"],
                "plan": {"method": "POST", "url": UNIT},
                "observation": {"ok": True, "status": 200},
            },
            "created_at": "2026-09-19T00:00:00Z",
        }
    )
    answer = {"status": "inconclusive", "missing": ["counterexample"], "reason": "same look"}

    def hook(*_args):  # noqa: ANN002, ANN202
        # The close-out pass tells the model there is no further attempt, so a different
        # answer is what a settled run looks like; the loop must have got there by then.
        return dict(answer)

    readings = [
        _verify_one_obligation(
            store=store,
            engagement_id="eng",
            ledger=ledger,
            global_state=SimpleNamespace(metadata={}),
            verdict_hook=hook,
            actor="test",
        )
        for _ in range(4)
    ]

    assert readings[0]["recorded"] == 1
    assert [item["reason"] for item in readings[1:3]] == [
        "verdict_unchanged",
        "verdict_unchanged",
    ]
    # The fourth pass has spent the budget, so it asks as a close-out and writes the
    # terminal state with the named gap instead of asking the same question again.
    assert readings[3]["recorded"] == 1
    written = [
        e for e in store.events if e["event_type"] == "agent_runtime.evidence_judgement_recorded"
    ]
    assert len(written) == 2, "one verdict row per decision, and the close-out is one"
    assert "verdict_retry_budget_exhausted" in written[-1]["payload"]["evidence_judgements"][0]["missing"]


def test_the_answer_comparison_compares_gaps_and_references() -> None:
    """The thrash: one obligation collected 47 verdicts in eleven minutes.

    Measured on ``eng_accept_20260919_dvwa_full_r23`` -- accepted and inconclusive
    alternating, a few seconds apart.  A pass that reaches the answer the obligation
    already has decided nothing a reader can see, and it spends the attempt budget the
    next look needs.
    """

    from netsec_control_plane.agent_framework_bridge import (
        _previous_verdict_for_obligation,
        _verdict_answer,
    )

    record = next(iter(_obligation_ledger().records.values()))
    stored = {
        "status": "inconclusive",
        "missing": ["counterexample"],
        "evidence_refs": [EVIDENCE_REF],
    }
    events = [
        {
            "event_type": "agent_runtime.evidence_judgement_recorded",
            "payload": {
                "evidence_judgements": [
                    {"claim_id": record.obligation_id, "class": "sqli", **stored}
                ]
            },
            "created_at": "2026-09-19T00:00:00Z",
        }
    ]
    previous = _previous_verdict_for_obligation(events, record.obligation_id)

    assert _verdict_answer(previous) == _verdict_answer(dict(stored))
    # A different gap, or a different status, IS a new answer and must be written.
    assert _verdict_answer(previous) != _verdict_answer({**stored, "missing": ["reason"]})
    assert _verdict_answer(previous) != _verdict_answer({**stored, "status": "refuted"})
    # A reference is evidence, not a decision: the platform adds one from the experiment
    # when the model cites none, so it cannot be part of "is this the same answer".
    assert _verdict_answer(previous) == _verdict_answer({**stored, "evidence_refs": []})


def test_a_verdict_is_not_recorded_before_any_experiment_has_run() -> None:
    """Nothing observed, nothing to judge -- and it must not spend an attempt.

    Measured on ``eng_accept_20260919_dvwa_full_r23``: the verify role arrived before the
    obligation's experiment, wrote the named gap as a *terminal* ``not_attempted`` three
    times eleven seconds apart, and the attempt counter -- which counts recorded verdicts
    -- was spent with them.  The obligation was closed for good, and the probe that
    returned the decisive MariaDB syntax error arrived six minutes later.  The run had
    done the work; the loop had already given up on it.
    """

    from types import SimpleNamespace

    from netsec_control_plane.agent_framework_bridge import _verify_one_obligation

    store = _Store()
    ledger = _obligation_ledger()

    reading = _verify_one_obligation(
        store=store,
        engagement_id="eng",
        ledger=ledger,
        global_state=SimpleNamespace(metadata={}),
        verdict_hook=None,
        actor="test",
    )

    assert reading["recorded"] == 0
    assert reading["reason"] == "no_observation_yet"
    assert store.events == [], "an unobserved obligation must stay open with its budget intact"


def _exhausted_attempts(store: _Store, obligation_id: str) -> None:
    """Three verdicts for one obligation: the next verify call is its close-out."""

    for _ in range(3):
        store.append_event(
            "eng",
            event_type="agent_runtime.evidence_judgement_recorded",
            actor="test",
            payload={
                "evidence_judgements": [
                    {
                        "claim_id": obligation_id,
                        "status": "inconclusive",
                        "reason": "the login page answered, not the unit",
                        "missing": ["authenticated_variant"],
                    }
                ]
            },
        )


def test_the_close_out_answer_is_the_verdict_when_it_is_usable() -> None:
    """The last attempt is a close-out, and the model's answer is not thrown away.

    Measured while auditing the verify role (2026-09-18): ``_verify_one_obligation``
    asked the model one final time with its own previous answers in hand and then
    overwrote the answer unconditionally with the platform's ``inconclusive``.  The
    ledger read "the platform decided" for work the model had just decided, and the
    call was paid for and dropped.
    """

    from types import SimpleNamespace

    from netsec_control_plane.agent_framework_bridge import _verify_one_obligation

    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))
    _exhausted_attempts(store, record.obligation_id)
    seen: list[dict[str, object]] = []

    def hook(obligation, experiments):  # noqa: ANN001, ANN202, ARG001
        seen.append(dict(obligation))
        return {
            "status": "not_attempted",
            "reason": "every attempt read the login gate; the unit itself was never fetched",
            "missing": ["fetch_not_recorded"],
        }

    reading = _verify_one_obligation(
        store=store,
        engagement_id="eng",
        ledger=ledger,
        global_state=SimpleNamespace(metadata={}),
        verdict_hook=hook,
        actor="test",
    )

    assert reading["status"] == "not_attempted"
    assert reading["decided_by"] == "model"
    assert seen and seen[0]["close_out"] is True
    assert "no further attempt" in str(seen[0]["close_out_reason"])
    written = store.events[-1]["payload"]["evidence_judgements"][0]
    assert written["status"] == "not_attempted"
    assert written["decided_by"] == "model"
    # The model's own gap survives; the budget marker is added beside it because
    # this write is the one that spends the retry budget (the obligation ledger
    # keeps an unsettled verdict open until it sees that marker).
    assert written["missing"] == ["fetch_not_recorded", "verdict_retry_budget_exhausted"]


def test_a_close_out_without_a_usable_answer_is_the_platforms_named_gap() -> None:
    """No answer at all still closes the obligation -- as a gap with a name."""

    from types import SimpleNamespace

    from netsec_control_plane.agent_framework_bridge import _verify_one_obligation

    store = _Store()
    ledger = _obligation_ledger()
    record = next(iter(ledger.records.values()))
    _exhausted_attempts(store, record.obligation_id)

    reading = _verify_one_obligation(
        store=store,
        engagement_id="eng",
        ledger=ledger,
        global_state=SimpleNamespace(metadata={}),
        verdict_hook=lambda _obligation, _experiments: {},
        actor="test",
    )

    assert reading["status"] == "inconclusive"
    assert reading["decided_by"] == "platform"
    written = store.events[-1]["payload"]["evidence_judgements"][0]
    assert written["missing"] == ["verdict_retry_budget_exhausted"]
    assert "close-out answer carried no usable status" in written["reason"]
