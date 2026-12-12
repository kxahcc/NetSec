"""Applicability judging: the model decides, the floor is only a safety net.

Decision (review 03): the platform owns the framework, the model owns the
content.  These tests pin the four readings that prove the model is in the loop
and that nothing disappears silently.
"""

from __future__ import annotations

from netsec_control_plane.applicability import (
    DECIDED_BY_FLOOR,
    DECIDED_BY_MODEL,
    MISSING_APPLICABILITY_UNREVIEWED,
    MISSING_NARROWING_BASIS,
    MISSING_NARROWING_REASON,
    build_applicability,
    record_from_item,
    summarize_applicability,
)
from netsec_legacy_v2_runtime.agent_worker_runner import _note_unreviewed_applicability
from netsec_control_plane.judgement_ledger import ledger_from_events, summarize
from netsec_legacy_v2_runtime.runner_helpers import _normalized_applicability_records

UNITS = [
    {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
    {"endpoint": "http://h/upload", "method": "POST", "location": "upload", "name": "file"},
]


def _floor(location: str) -> tuple[str, ...]:
    return {
        "query": ("sqli", "xss"),
        "upload": ("file_upload",),
    }.get(location, ())


def test_unreviewed_units_stay_visible_as_not_attempted() -> None:
    records = build_applicability(units=UNITS, floor_classes_for=_floor)
    summary = summarize_applicability(records)
    assert summary["unit_count"] == 2
    assert summary["model_authored_unit_count"] == 0
    assert summary["unreviewed_unit_count"] == 2
    assert summary["zero_model_units_run"] is True, "no model participation is an alert"
    assert all(MISSING_APPLICABILITY_UNREVIEWED in record.missing for record in records)


def test_non_data_controls_do_not_become_proof_applicability_units() -> None:
    units = [
        {
            "endpoint": "http://h/login.php",
            "method": "POST",
            "location": "body_form",
            "name": "user_token",
            "declared_type": "hidden",
            "sample": "csrf-token",
        },
        {
            "endpoint": "http://h/vulnerabilities/upload",
            "method": "POST",
            "location": "body_form",
            "name": "MAX_FILE_SIZE",
            "declared_type": "hidden",
            "sample": "100000",
        },
        {
            "endpoint": "http://h/config",
            "method": "GET",
            "location": "query",
            "name": "C",
            "sample": "N;O=D",
        },
        {
            "endpoint": "http://h/search",
            "method": "GET",
            "location": "query",
            "name": "q",
        },
    ]

    records = build_applicability(units=units, floor_classes_for=lambda _location: ("sqli",))

    assert [record.unit_key[3] for record in records] == ["q"]


def test_completed_coverage_turn_gets_one_applicability_repair_ask() -> None:
    task = {
        "metadata": {
            "stage_guidance": {
                "workbench": {
                    "coverage_gaps": {
                        "unreviewed_units": UNITS,
                        "unreviewed_unit_count": 2,
                    }
                }
            }
        }
    }
    normalized = _note_unreviewed_applicability(
        {"status": "completed", "summary": "surface mapped"},
        task=task,
    )

    assert normalized["failure_attribution"]["category"] == "structured_output_invalid"
    assert normalized["failure_attribution"]["blockers"] == [
        "applicability_records_missing:2"
    ]


def test_applicability_repair_ask_accepts_the_model_s_own_judgements() -> None:
    task = {
        "metadata": {
            "stage_guidance": {
                "workbench": {
                    "coverage_gaps": {
                        "unreviewed_units": UNITS,
                        "unreviewed_unit_count": 2,
                    }
                }
            }
        }
    }
    normalized = _note_unreviewed_applicability(
        {
            "status": "completed",
            "summary": "surface mapped",
            "metadata": {
                "applicability_records": [
                    {
                        **UNITS[0],
                        "classes": ["sqli"],
                        "basis": ["ev:1"],
                    },
                    {
                        **UNITS[1],
                        "classes": ["file_upload"],
                        "basis": ["ev:2"],
                    },
                ]
            },
        },
        task=task,
    )

    assert "failure_attribution" not in normalized


def test_model_record_supersedes_the_floor_and_counts_as_authored() -> None:
    records = build_applicability(
        units=UNITS,
        floor_classes_for=_floor,
        model_records=[
            {
                "endpoint": "http://h/item",
                "method": "GET",
                "location": "query",
                "name": "id",
                "classes": ["sqli", "idor"],
                "basis": ["ev_tool_1"],
                "decided_by": "model",
            }
        ],
    )
    summary = summarize_applicability(records)
    assert summary["model_authored_unit_count"] == 1
    assert summary["model_authored_unit_ratio"] == 0.5
    assert summary["unreviewed_unit_count"] == 1
    authored = next(record for record in records if record.reviewed)
    assert authored.decided_by == DECIDED_BY_MODEL
    assert "idor" in authored.classes, "the model may extend past the floor"


def test_applicability_uses_the_shared_class_identity() -> None:
    records = build_applicability(
        units=UNITS,
        floor_classes_for=_floor,
        model_records=[
            {
                "endpoint": "http://h/item",
                "method": "GET",
                "location": "query",
                "name": "id",
                "classes": ["SQL Injection", "dom-xss"],
                "narrowed": ["LFI"],
                "basis": ["observed response has no include sink"],
                "reason": "No local file include primitive was observed.",
                "decided_by": "model",
            }
        ],
    )

    authored = next(record for record in records if record.reviewed)
    assert authored.classes == ("sqli", "xss")
    assert authored.narrowed == ("path_traversal",)


def test_narrowing_without_an_observation_is_not_a_judgement() -> None:
    """F87 (2026-09-17 external review): the criterion is structural.

    It used to be a 14-phrase English keyword list matched against the model's
    reason text, so the same observation written in Chinese counted as "never
    judged".  A narrowing is a judgement when it states a reason *and* names the
    observation it read.
    """

    ungrounded = record_from_item(
        {
            "endpoint": "http://h/item",
            "method": "GET",
            "location": "query",
            "name": "id",
            "classes": ["sqli"],
            "narrowed": ["xss"],
            "reason": "",
        }
    )
    assert ungrounded is not None
    assert ungrounded.decided_by == DECIDED_BY_FLOOR
    assert MISSING_NARROWING_REASON in ungrounded.missing

    # A reason with no observation reference is prose the platform cannot check.
    prose_only = record_from_item(
        {
            "endpoint": "http://h/item",
            "method": "GET",
            "location": "query",
            "name": "id",
            "classes": ["sqli"],
            "narrowed": ["xss"],
            "reason": "no echo of the parameter was observed",
            "basis": [],
        }
    )
    assert prose_only is not None
    assert prose_only.decided_by == DECIDED_BY_FLOOR
    assert MISSING_NARROWING_BASIS in prose_only.missing

    # Any wording in any language counts, as long as the observation is cited.
    for reason in (
        "value is numeric only and never echoed in the response",
        "这个参数只被当作数字使用，响应里没有回显",
        "sieht statisch aus: derselbe Antwortkoerper ohne und mit Nutzlast",
    ):
        grounded = record_from_item(
            {
                "endpoint": "http://h/item",
                "method": "GET",
                "location": "query",
                "name": "id",
                "classes": ["sqli"],
                "narrowed": ["xss"],
                "reason": reason,
                "basis": ["ev_tool_1"],
            }
        )
        assert grounded is not None, reason
        assert grounded.decided_by == DECIDED_BY_MODEL, reason
        assert grounded.narrowing_justified is True, reason


def test_narrowed_with_reason_ratio_is_reported() -> None:
    records = build_applicability(
        units=UNITS,
        floor_classes_for=_floor,
        model_records=[
            {
                "endpoint": "http://h/item",
                "method": "GET",
                "location": "query",
                "name": "id",
                "classes": ["sqli"],
                "narrowed": ["xss"],
                "reason": "no echo of the parameter was observed",
                "basis": ["ev_tool_1"],
            },
            {
                "endpoint": "http://h/upload",
                "method": "POST",
                "location": "upload",
                "name": "file",
                "classes": [],
                "narrowed": ["file_upload"],
                "reason": "because",
                "basis": [],
            },
        ],
    )
    summary = summarize_applicability(records)
    assert summary["narrowed_unit_count"] == 2
    # Only the narrowing that cites the observation it rested on counts.
    assert summary["narrowed_with_reason_ratio"] == 0.5
    assert summary["narrowed_unjustified_count"] == 1


class _TurnEvent:
    """Minimal stand-in for the recorded turn event the ledger reads."""

    def __init__(self, payload: dict) -> None:
        self.event_type = "agent_runtime.tool_loop_turn_recorded"
        self.payload = payload
        self.created_at = "2026-09-16T00:00:00Z"


def test_model_applicability_records_survive_the_write_path() -> None:
    """Regression (r12s, 2026-09-16): the ask existed, the write path did not.

    The controlled run reported ``model-authored units=0/46`` with 46 unreviewed
    units: the node guidance asked for applicability judgements, but nothing
    copied the model's ``applicability_records`` into the recorded turn
    metadata, so the ledger could never see them.  Writing them down is what
    makes "the model judged this" a recorded fact instead of an intention.
    """

    records = _normalized_applicability_records(
        {
            "applicability_records": [
                {
                    "endpoint": "http://h/item",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                    "classes": ["sqli"],
                    "basis": ["error diff on id=1'"],
                    "decided_by": "model",
                    "unexpected_key": "dropped",
                },
                {"endpoint": "", "name": "id"},
            ]
        }
    )
    assert len(records) == 1, "a record without endpoint+name cannot match a unit"
    assert records[0]["classes"] == ["sqli"]
    assert "unexpected_key" not in records[0]

    ledger = ledger_from_events(
        (
            _TurnEvent(
                {
                    "task_id": "task.web.surface.eng-x",
                    "metadata": {"applicability_records": records},
                }
            ),
        )
    )
    summary = summarize(ledger)
    assert summary["applicability_record_count"] == 1
    assert summary["model_authored_unit_count"] == 1
    assert summary["zero_model_units_run"] is False


def test_the_ledger_and_the_report_read_one_ratio_from_one_predicate() -> None:
    """F87: ``narrowed_with_reason_ratio`` used to be computed twice.

    The report asked the keyword list; the ledger summary asked "is the reason
    string non-empty".  Two surfaces, one run, two numbers.  Both now call the
    single structural predicate, so the fixture below (one grounded narrowing,
    one prose-only narrowing) must read 0.5 in both places.
    """

    model_records = [
        {
            "endpoint": "http://h/item",
            "method": "GET",
            "location": "query",
            "name": "id",
            "classes": ["sqli"],
            "narrowed": ["xss"],
            "reason": "说明：响应里没有回显该参数",
            "basis": ["ev_tool_9"],
        },
        {
            "endpoint": "http://h/other",
            "method": "GET",
            "location": "query",
            "name": "q",
            "classes": ["sqli"],
            "narrowed": ["xss"],
            "reason": "看起来不像",
            "basis": [],
        },
    ]
    units = [
        {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
        {"endpoint": "http://h/other", "method": "GET", "location": "query", "name": "q"},
    ]
    report_side = summarize_applicability(
        build_applicability(
            units=units,
            floor_classes_for=_floor,
            model_records=model_records,
        )
    )

    ledger = ledger_from_events(
        (
            _TurnEvent(
                {
                    "task_id": "task.web.surface.eng-x",
                    "metadata": {"applicability_records": model_records},
                }
            ),
        )
    )
    ledger_side = summarize(ledger)

    assert report_side["narrowed_unit_count"] == 2
    assert report_side["narrowed_with_reason_ratio"] == 0.5
    assert ledger_side["narrowed_unit_count"] == 2
    assert ledger_side["narrowed_with_reason_ratio"] == report_side["narrowed_with_reason_ratio"]


def test_the_platform_records_what_it_loaded_even_without_a_model_contract() -> None:
    """r13/r14 (2026-09-16): ``skill_contract 0 turn(s)`` while skills *were*
    loaded, because the ledger only ever saw the model's own contract.  The
    platform now states what it made available/loaded and marks the model's part
    explicitly absent, so the reading is honest instead of silently zero, and
    "no model participation" stays visible through ``decided_by``.
    """

    from netsec_legacy_v2_runtime.runner_helpers import _normalize_final_agent_response

    out = _normalize_final_agent_response(
        {"status": "completed", "summary": "did the work"},
        message={"role": "assistant", "content": ""},
        envelope={
            "response_language": "en-US",
            "context_refs": {"skill_refs": ["wstg-info-01"]},
        },
        task={"worker_kind": "web_surface", "metadata": {}},
    )

    contract = out["metadata"]["skill_contract"]
    assert contract["decided_by"] == "platform"
    assert contract["loaded"] == ["wstg-info-01"]
    assert contract["recommended"] == []
    assert "did not emit" in contract["note"]

    # A model-authored contract is never overwritten by the platform's.
    model_out = _normalize_final_agent_response(
        {
            "status": "completed",
            "summary": "did the work",
            "skill_contract": {
                "required": ["web"],
                "recommended": [{"skill": "wstg-info-01", "basis": "fingerprint"}],
                "loaded": ["wstg-info-01"],
                "rejected": [],
                "decided_by": "model",
            },
        },
        message={"role": "assistant", "content": ""},
        envelope={"response_language": "en-US"},
        task={"worker_kind": "web_surface", "metadata": {}},
    )
    assert model_out["metadata"]["skill_contract"]["decided_by"] == "model"


def test_a_turn_that_ignores_the_asked_applicability_units_leaves_a_named_gap() -> None:
    """r12/r13/r14 (2026-09-16): the prompt asked for applicability_records and
    the reading stayed 0/46 because nothing checked; the ask and the check now
    read the same source.

    The omission is a *reading*, not a failed contract.  r25 (2026-09-20) made it a
    hard one: 9 turns carried that blocker for the one missing field -- 7 of them the
    Stage-1 Web surface task, which had answered its own contract -- and each retry was a
    model call forbidden from gathering anything.  The units stay counted as unreviewed,
    which is what the coverage reading (`unreviewed_unit_count` and the unit list beside
    it) already publishes.
    """

    from netsec_legacy_v2_runtime.runner_helpers import _normalize_final_agent_response

    gaps = {
        "request": "请为每个输入单元给出 applicability_records",
        "unreviewed_units": [
            {"endpoint": "http://h/item", "location": "query", "name": "id"},
            {"endpoint": "http://h/upload", "location": "upload", "name": "file"},
        ],
        "unreviewed_unit_count": 2,
    }
    task = {
        "worker_kind": "web_surface",
        "metadata": {
            "stage_guidance": {"feedback": "", "workbench": {"coverage_gaps": gaps}}
        },
    }

    ignored = _normalize_final_agent_response(
        {"status": "completed", "summary": "done"},
        message={"role": "assistant", "content": ""},
        envelope={"response_language": "en-US"},
        task=task,
    )
    assert ignored["status"] == "completed", "a missing record is not a failed turn"
    assert "applicability_records_missing" not in (
        ignored["failure_attribution"].get("blockers") or []
    )
    assert "applicability_gap" not in ignored["metadata"], (
        "the unreviewed count is already published by the coverage reading; a second "
        "per-turn copy would be a field with no reader"
    )

    answered = _normalize_final_agent_response(
        {
            "status": "completed",
            "summary": "done",
            "applicability_records": [
                {
                    "endpoint": "http://h/item",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                    "classes": ["sqli"],
                    "basis": ["id is reflected"],
                    "decided_by": "model",
                }
            ],
        },
        message={"role": "assistant", "content": ""},
        envelope={"response_language": "en-US"},
        task=task,
    )
    assert answered["status"] == "completed", "a recorded judgement is not deferred"


def test_the_applicability_ask_is_part_of_the_turn_s_output_contract() -> None:
    """F78 (r22 2026-09-17): the platform deferred 35 turns for a field its own
    contract never named, so the model kept answering the contract it was given.
    Whatever the platform enforces has to be in the contract it sends."""

    from netsec_legacy_v2_runtime.runner_helpers import _initial_messages_parts

    gaps = {
        "request": "请为每个输入单元给出 applicability_records",
        "unreviewed_units": [
            {"endpoint": "http://h/item", "location": "query", "name": "id"},
            {"endpoint": "http://h/upload", "location": "upload", "name": "file"},
        ],
        "unreviewed_unit_count": 2,
    }
    task = {
        "worker_kind": "web_surface",
        "task_id": "task-applicability-contract",
        "title": "Map the surface",
        "objective": "Judge which classes each unit can carry.",
        "metadata": {
            "stage_guidance": {"feedback": "", "workbench": {"coverage_gaps": gaps}}
        },
    }

    messages, dynamic_messages = _initial_messages_parts(
        envelope={"response_language": "en-US", "engagement_id": "eng-1"},
        task=task,
    )
    blob = "\n".join(
        str(item.get("content") or "") for item in (*messages, *dynamic_messages)
    )

    assert "本轮输出契约可选字段" in blob
    assert "`applicability_records`" in blob
    assert "不会让本轮失败" in blob


def test_a_target_without_unreviewed_units_is_not_asked() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import _initial_messages_parts

    task = {
        "worker_kind": "web_surface",
        "task_id": "task-no-gaps",
        "title": "Map the surface",
        "objective": "Nothing to judge.",
        "metadata": {
            "stage_guidance": {"feedback": "", "workbench": {"coverage_gaps": {}}}
        },
    }

    messages, dynamic_messages = _initial_messages_parts(
        envelope={"response_language": "en-US", "engagement_id": "eng-1"},
        task=task,
    )
    blob = "\n".join(
        str(item.get("content") or "") for item in (*messages, *dynamic_messages)
    )

    assert "本轮输出契约可选字段" not in blob
