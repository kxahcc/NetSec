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
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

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


def test_declared_stage_observation_status_is_not_an_illegal_judge_row() -> None:
    summary = summarize_dialect(
        [
            _turn(
                [
                    {
                        "claim_kind": "observation",
                        "status": "supported",
                        "shape": "response_bound",
                        "evidence_refs": ["ev-live"],
                        "note": "The target returned HTTP 200.",
                    }
                ]
            )
        ]
    )

    assert summary["dialect_rows_seen"] == 1
    assert summary["dialect_rows_illegal"] == 0
    assert summary["dialect_rows_not_judgements"] == 1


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


def _row(rows: list[dict]) -> tuple:
    from types import SimpleNamespace

    return (
        SimpleNamespace(
            event_type="agent_runtime.tool_loop_turn_recorded",
            payload={"metadata": {"evidence_judgements": rows}},
        ),
    )


def test_an_observation_row_does_not_owe_a_verdict_either() -> None:
    """F116 (2026-09-18): the mirror of F79, for the status field.

    The controlled run's ``dialect`` read ``rows=121 illegal=36``, and 18 of those 36
    were rows shaped like ``{"claim": "Target HTTP service and login wall exist and are
    reachable", "shape": "response_bound", "claim_kind": "observation", ...}`` -- every
    one an observation.  "The login wall exists" has no verdict *by design*, so
    counting it as unreadable made the reading say the model could not speak the
    contract when the row was exactly what the contract asks observations to be.
    """

    summary = summarize_dialect(
        _row(
            [
                {
                    "claim": "Target HTTP service and login wall exist and are reachable",
                    "shape": "response_bound",
                    "confidence": "high",
                    "evidence_refs": ["ev_tool_1"],
                    "information_source": "observation",
                    "claim_kind": "observation",
                }
            ]
        )
    )

    assert summary["dialect_by_field"]["status"]["not_applicable"] == 1
    assert summary["dialect_by_field"]["status"]["missing"] == 0
    assert summary["dialect_rows_illegal"] == 0


def test_a_finding_that_forgot_its_verdict_is_still_illegal() -> None:
    """The exception is the observation, not the missing word.

    ``information_source`` is defaulted to ``observation`` on every row by the
    normaliser, so keying the exception on it would legalise any row at all.  A row
    that claims a vulnerability class and states no verdict is still unreadable.
    """

    summary = summarize_dialect(
        _row(
            [
                {
                    "claim": "The id parameter looks injectable",
                    "category": "sqli",
                    "evidence_refs": ["ev_tool_1"],
                    "information_source": "observation",
                }
            ]
        )
    )

    assert summary["dialect_by_field"]["status"]["missing"] == 1
    assert summary["dialect_rows_illegal"] == 1


def test_the_class_value_is_read_even_when_the_key_is_the_contract_spelling() -> None:
    """The key rate answers "did the model use our keys", not "did it use our classes".

    Measured on the first full acceptance run: ``class normalization=0.04`` read as "the
    model rarely speaks our classes" while it actually meant "the model nearly always used
    the key ``class``".  The same rows carried 131 alias spellings and one class the
    vocabulary has never heard of, and none of that was visible.
    """

    summary = summarize_dialect(
        [
            _turn(
                [
                {
                    "channel_id": "ch-1",
                    "class": "information_disclosure",
                    "status": "accepted",
                    "evidence": ["ev_1"],
                },
                {
                    "channel_id": "ch-2",
                    "class": "totally_new_class",
                    "status": "accepted",
                    "evidence": ["ev_2"],
                },
                {
                    "channel_id": "ch-3",
                    "class": "technology",
                    "status": "observed",
                    "evidence": ["ev_3"],
                },
                ]
            )
        ]
    )

    values = summary["dialect_class_values"]
    assert values["alias"] == 1  # information_disclosure is info_disclosure
    assert values["custom"] == 1  # kept as written, and named
    assert values["surface"] == 1  # technology is a surface fact, not a class
    assert summary["dialect_class_canonical_tokens"]["info_disclosure"]["alias"] == 1


def test_a_verdict_that_inherits_its_class_is_not_counted_as_unclassed() -> None:
    """The identity carries the class; a verdict does not have to restate it."""

    summary = summarize_dialect(
        [
            _Event(
                {
                    "metadata": {
                        "agent_hypotheses": [
                            {"claim_id": "ch-1", "category": "information_disclosure"}
                        ]
                    }
                }
            ),
            _turn(
                [
                    {
                        "channel_id": "ch-1",
                        "status": "accepted",
                        "evidence": ["ev_1"],
                    }
                ]
            ),
        ]
    )

    assert summary["dialect_class_values"]["missing"] == 0
    assert summary["dialect_class_canonical_tokens"]["info_disclosure"]["alias"] == 1
