# -*- coding: utf-8 -*-
"""Host recovery / host evidence checkpoint normalization tests.

Regression: event payloads sometimes carry fully-prefixed (or doubly-prefixed)
checkpoint URIs, which previously inflated host evidence with duplicated
langgraph://checkpoint/langgraph://checkpoint/... artifact entries.
"""
from netsec_control_plane.recovery import _checkpoint_ids, _normalize_checkpoint_id


def test_normalize_checkpoint_id_strips_repeated_prefixes() -> None:
    assert _normalize_checkpoint_id("1f198daa-bea6-6671-8035-d7dd32bb5e12") == "1f198daa-bea6-6671-8035-d7dd32bb5e12"
    assert (
        _normalize_checkpoint_id("langgraph://checkpoint/1f198daa-bea6-6671-8035-d7dd32bb5e12")
        == "1f198daa-bea6-6671-8035-d7dd32bb5e12"
    )
    assert (
        _normalize_checkpoint_id(
            "langgraph://checkpoint/langgraph://checkpoint/langgraph://checkpoint/1f198daa-bea6-6671-8035-d7dd32bb5e12"
        )
        == "1f198daa-bea6-6671-8035-d7dd32bb5e12"
    )


def test_checkpoint_ids_collects_bare_ids_from_nested_payload() -> None:
    payload = {
        "checkpoint_id": "langgraph://checkpoint/aaa",
        "metadata": {
            "materialized_checkpoint_id": "langgraph://checkpoint/langgraph://checkpoint/bbb",
        },
        "refs": [
            {"resume_from_checkpoint_id": "langgraph://checkpoint/ccc"},
            {"checkpoint_ids": ["langgraph://checkpoint/ddd", "eee"]},
        ],
    }
    ids = set(_checkpoint_ids(payload))
    assert ids == {"aaa", "bbb", "ccc", "ddd", "eee"}


def test_deduped_checkpoint_ids_after_normalization() -> None:
    payload = {
        "checkpoint_id": "langgraph://checkpoint/same-id",
        "metadata": {
            "checkpoint_ids": [
                "langgraph://checkpoint/same-id",
                "langgraph://checkpoint/langgraph://checkpoint/same-id",
            ]
        },
    }
    assert list(dict.fromkeys(_checkpoint_ids(payload))) == ["same-id"]