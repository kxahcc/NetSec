"""F22: the platform speaks the model's dialects -- and now counts how often it must.

Accepting synonyms was already implemented (channel/category/verdict, channel_verdicts
mapped onto judgements).  What was missing is the reading: whether the contract speaks
the model's language, and how often a row was unreadable.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.dialect_reading import FIELD_KEYS, summarize_dialect  # noqa: E402
from netsec_control_plane.judgement_ledger import _coerce_status  # noqa: E402


class _Event:
    def __init__(self, payload: dict) -> None:
        self.event_type = "agent_runtime.tool_loop_turn_recorded"
        self.payload = payload


def _turn(rows: list[dict]) -> _Event:
    return _Event({"metadata": {"evidence_judgements": rows}})


def test_a_canonical_turn_needs_no_normalisation() -> None:
    summary = summarize_dialect(
        [
            _turn(
                [
                    {
                        "channel_id": "ch-1",
                        "class": "sqli",
                        "status": "accepted",
                        "evidence": ["ev_1"],
                    }
                ]
            )
        ]
    )
    assert summary["dialect_rows_seen"] == 1
    assert summary["dialect_aliases_used"] == {}
    assert all(rate == 0.0 for rate in summary["dialect_normalization_rate"].values())
    assert summary["dialect_rows_illegal"] == 0


def test_the_synonyms_a_model_actually_writes_are_counted_as_normalisation() -> None:
    summary = summarize_dialect(
        [
            _turn(
                [
                    {"channel": "ch-9", "category": "command_injection", "verdict": "confirmed", "evidence_ref": "ev_9"}
                ]
            )
        ]
    )
    assert summary["dialect_rows_seen"] == 1
    assert summary["dialect_by_field"]["id"]["alias"] == 1
    assert summary["dialect_by_field"]["class"]["alias"] == 1
    assert summary["dialect_by_field"]["status"]["alias"] == 1
    assert summary["dialect_by_field"]["evidence"]["alias"] == 1
    assert summary["dialect_normalization_rate"]["status"] == 1.0
    assert summary["dialect_aliases_used"]["channel"] == 1
    assert summary["dialect_rows_illegal"] == 0


def test_a_row_without_id_or_status_is_counted_illegal() -> None:
    summary = summarize_dialect([_turn([{"reason": "looks vulnerable to me"}])])
    assert summary["dialect_rows_illegal"] == 1
    assert summary["dialect_illegal_rate"] == 1.0
    assert summary["dialect_by_field"]["id"]["missing"] == 1
    assert summary["dialect_by_field"]["status"]["missing"] == 1


def test_channel_verdicts_are_read_as_rows_too() -> None:
    summary = summarize_dialect(
        [_Event({"metadata": {"channel_verdicts": [{"channel": "ch-1", "verdict": "refuted", "class": "xss"}]}})]
    )
    assert summary["dialect_rows_seen"] == 1
    assert summary["dialect_normalization_rate"]["id"] == 1.0


def test_normalisation_does_not_change_the_meaning() -> None:
    """A synonym must land on the same state as the canonical word, not a new one."""

    assert _coerce_status("confirmed") == _coerce_status("accepted")
    assert _coerce_status("insufficient") == _coerce_status("needs_evidence")
    assert _coerce_status("unresolved") == _coerce_status("needs_evidence")
    assert {field for field, _c, _k in FIELD_KEYS} == {"id", "class", "status", "evidence"}


def test_an_empty_stream_is_a_visible_zero() -> None:
    summary = summarize_dialect([])
    assert summary["dialect_rows_seen"] == 0
    assert summary["dialect_rows_illegal"] == 0
    assert summary["dialect_readable"] == "no judgement rows recorded"


def test_a_class_inherited_from_the_registration_is_not_missing() -> None:
    """F79 (r22 2026-09-17): the ledger resolves a verdict's class from the
    registration of the same claim id, while this reading counted those rows as
    "missing class" -- r22 read "normalization 0.0 / missing 94" although the
    ledger itself found only seven rows nobody had classified."""

    from types import SimpleNamespace

    registration = SimpleNamespace(
        event_type="agent_runtime.host_stage_tool_loop_progress",
        payload={
            "work_orders": [
                {"id": "chan-1", "url": "http://h/item?id=1", "category": "sqli"}
            ]
        },
    )
    verdict = SimpleNamespace(
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={
            "metadata": {
                "channel_verdicts": [
                    {
                        "channel": "chan-1",
                        "verdict": "confirmed",
                        "evidence_ref": "ev_1",
                    }
                ]
            }
        },
    )

    summary = summarize_dialect((registration, verdict))

    assert summary["dialect_by_field"]["class"]["missing"] == 0
    assert summary["dialect_by_field"]["class"]["alias"] == 1
    assert summary["dialect_normalization_rate"]["class"] == 1.0


def test_an_observation_row_does_not_owe_a_class() -> None:
    """F79 (r22): the 94 "class missing" rows were observation rows -- "Root
    redirects to the login page" is a fact, not a vulnerability class.  They are
    counted separately and leave the normalisation denominator."""

    from types import SimpleNamespace

    observation = SimpleNamespace(
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={
            "metadata": {
                "evidence_judgements": [
                    {
                        "claim": "Root serves the app and redirects to login",
                        "shape": "readback",
                        "evidence_ref": "ev_tool_1",
                        "bound_target": "http://h/",
                        "information_source": "observation",
                    }
                ]
            }
        },
    )

    summary = summarize_dialect((observation,))

    assert summary["dialect_by_field"]["class"]["missing"] == 0
    assert summary["dialect_by_field"]["class"]["not_applicable"] == 1
    assert "class:alias=0/missing=0/n_a=1" in summary["dialect_readable"]
