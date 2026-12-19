from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.poc_contracts import (  # noqa: E402
    PoCCreateRequest,
    PoCStore,
    SuccessCriteria,
    verify_poc_response,
)


def _store(tmp_path: Path) -> PoCStore:
    return PoCStore(tmp_path / "poc-contracts.json")


def _contract(store: PoCStore, *, criteria: SuccessCriteria | None = None) -> str:
    poc = store.create(
        "eng-1",
        PoCCreateRequest(
            channel_id="https://app.example.test/item",
            title="SQLi in id",
            tool="python",
            script_ref="artifacts/runs/aw-web_surface-x/poc.py",
            inputs={"url": "https://app.example.test/item?id=1"},
            success_criteria=criteria or SuccessCriteria(),
        ),
    )
    return poc.poc_id


def test_poc_store_roundtrip(tmp_path: Path) -> None:
    store = _store(tmp_path)
    poc_id = _contract(store)
    poc = store.get("eng-1", poc_id)
    assert poc is not None
    assert poc.status == "draft"
    assert poc.script_ref.endswith("poc.py")
    assert len(store.list("eng-1")) == 1
    assert store.list("eng-2") == ()


def test_verify_poc_with_canary_hit_validates(tmp_path: Path) -> None:
    store = _store(tmp_path)
    poc_id = _contract(
        store,
        criteria=SuccessCriteria(canary_id="canary-1", require_oob=False),
    )
    poc = store.get("eng-1", poc_id)
    assert poc is not None
    verdict, checks, reason = verify_poc_response(
        poc,
        response_status=200,
        response_length=100,
        response_text="SELECT * FROM items WHERE id=nc-abc",
        canary_hits=("canary-1",),
        oob_hit=False,
    )
    assert verdict == "validated"
    assert any(check["criterion"] == "canary" and check["passed"] for check in checks)
    assert "satisfied" in reason


def test_verify_poc_without_canary_hit_is_negative(tmp_path: Path) -> None:
    store = _store(tmp_path)
    poc_id = _contract(
        store,
        criteria=SuccessCriteria(canary_id="canary-1"),
    )
    poc = store.get("eng-1", poc_id)
    assert poc is not None
    verdict, checks, _ = verify_poc_response(
        poc,
        response_status=200,
        response_length=100,
        response_text="no marker",
        canary_hits=(),
        oob_hit=False,
    )
    assert verdict == "negative"


def test_verify_poc_status_and_regex_criteria(tmp_path: Path) -> None:
    store = _store(tmp_path)
    poc_id = _contract(
        store,
        criteria=SuccessCriteria(status_codes=(500,), regex=r"stack trace|sqlite3"),
    )
    poc = store.get("eng-1", poc_id)
    assert poc is not None
    verdict, checks, _ = verify_poc_response(
        poc,
        response_status=500,
        response_length=512,
        response_text="sqlite3.OperationalError: near",
        canary_hits=(),
        oob_hit=False,
    )
    assert verdict == "validated"
    assert any(check["criterion"] == "status" and check["passed"] for check in checks)
    assert any(check["criterion"] == "regex" and check["passed"] for check in checks)


def test_verify_poc_without_criteria_stays_draft(tmp_path: Path) -> None:
    store = _store(tmp_path)
    poc_id = _contract(store)
    poc = store.get("eng-1", poc_id)
    assert poc is not None
    verdict, checks, reason = verify_poc_response(
        poc,
        response_status=200,
        response_length=100,
        response_text="x",
        canary_hits=(),
        oob_hit=False,
    )
    assert verdict == "draft"
    assert "no success criteria" in reason


def test_poc_verdict_update_persists_evidence(tmp_path: Path) -> None:
    store = _store(tmp_path)
    poc_id = _contract(store)
    updated = store.update_verdict(
        "eng-1",
        poc_id,
        verdict="validated",
        evidence_ref_ids=("ev:1", "ev:2"),
        next_action="escalate to L4",
    )
    assert updated is not None
    assert updated.status == "validated"
    assert updated.evidence_ref_ids == ("ev:1", "ev:2")
    assert updated.next_action == "escalate to L4"
