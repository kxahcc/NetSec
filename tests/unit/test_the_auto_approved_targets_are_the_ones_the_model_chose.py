"""Open mode auto-approves the targets the model's own batch is about.

Measured on eng_8de26749375f4715b088: the model's obligation selection ran eight times
before the target-selection gate fired (11:54:19 -> 11:55:28, gate 11:55:30), and the
handoff ignored all of it -- the targets came from the run's readiness set, and the record
said ``open_mode autonomous Stage 2 target selection``.  With one target that is invisible
(``all eligible`` happens to be the right answer, which is exactly why it hid); with
several it is the platform choosing instead of the model.

The operator's own description is the rule implemented here: the batch decide selected
*is* the auto-approved project.  When nobody chose, the record says ``batch_fallback``
instead of borrowing the model's authority, and a batch that names no eligible target
changes nothing.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402
from netsec_control_plane import obligation_runtime  # noqa: E402
from netsec_control_plane.agent_framework_bridge import (  # noqa: E402
    _stage2_eligible_selection,
)
from netsec_control_plane.obligations import ObligationKey, ObligationLedger  # noqa: E402

ASSETS = {
    "asset-a": "http://a.test/",
    "asset-b": "http://b.test/",
}


class _Store:
    def __init__(self) -> None:
        self.events: list = []

    def list_events(self, engagement_id: str) -> list:  # noqa: ANN202, ARG002
        return list(self.events)

    def get_asset(self, engagement_id: str, asset_id: str):  # noqa: ANN202, ARG002
        if asset_id not in ASSETS:
            raise KeyError(asset_id)
        return SimpleNamespace(asset_id=asset_id, value=ASSETS[asset_id])


def _obligation_on(endpoint: str) -> ObligationLedger:
    key = ObligationKey.build(
        domain="web", unit_kind="endpoint", endpoint=endpoint, claim_class="sqli"
    )
    return ObligationLedger.from_items([{"key": key, "origin": "enumeration"}])


def _state(batch: dict | None) -> NetSecAgentGlobalState:
    metadata: dict = {"stage2_ready_asset_ids": ["asset-a", "asset-b"]}
    if batch is not None:
        metadata["obligation_batch"] = batch
    return NetSecAgentGlobalState(engagement_id="eng-batch-1", metadata=metadata)


def _select(monkeypatch, endpoint: str, batch: dict | None) -> tuple[tuple[str, ...], str]:
    ledger = _obligation_on(endpoint)
    monkeypatch.setattr(
        obligation_runtime, "obligation_ledger_from_events", lambda events: ledger
    )
    return _stage2_eligible_selection(_Store(), "eng-batch-1", _state(batch))


def test_only_the_target_the_model_chose_is_auto_approved(monkeypatch) -> None:
    ledger = _obligation_on("http://a.test/login.php")
    selected = [record.obligation_id for record in ledger.records.values()]
    ids, source = _select(
        monkeypatch,
        "http://a.test/login.php",
        {"selected": selected, "decided_by": "model"},
    )
    assert ids == ("asset-a",), ids
    assert source == "model_batch"


def test_the_platforms_own_fallback_order_says_so(monkeypatch) -> None:
    ledger = _obligation_on("http://b.test/login.php")
    selected = [record.obligation_id for record in ledger.records.values()]
    ids, source = _select(
        monkeypatch,
        "http://b.test/login.php",
        {"selected": selected, "decided_by": "fallback"},
    )
    assert ids == ("asset-b",), ids
    assert source == "batch_fallback", "a fallback order must not read as the model's choice"


def test_a_batch_about_no_eligible_target_changes_nothing(monkeypatch) -> None:
    ledger = _obligation_on("http://elsewhere.test/x")
    selected = [record.obligation_id for record in ledger.records.values()]
    ids, source = _select(
        monkeypatch,
        "http://elsewhere.test/x",
        {"selected": selected, "decided_by": "model"},
    )
    assert ids == (), ids
    assert source == "model_batch_no_eligible_target", source


def test_with_no_recorded_batch_the_readiness_reading_stands(monkeypatch) -> None:
    ids, source = _select(monkeypatch, "http://a.test/login.php", None)
    assert ids == ("asset-a", "asset-b"), ids
    assert source == "stage2_ready", source


def test_the_mapping_agents_priority_is_a_stage2_target_decision(monkeypatch) -> None:
    ledger = _obligation_on("http://a.test/login.php")
    monkeypatch.setattr(
        obligation_runtime, "obligation_ledger_from_events", lambda events: ledger
    )
    store = _Store()
    store.events = [
        SimpleNamespace(
            event_type="stage1.prioritisation.recorded",
            payload={
                "items": [
                    {
                        "unit": "asset-a",
                        "priority": "high",
                        "reason": "The model chose this application first.",
                        "evidence_refs": ["evidence-a"],
                        "validation": {"tools": ["curl_http_probe"], "gate": "open_mode"},
                    }
                ]
            },
        )
    ]

    ids, source = _stage2_eligible_selection(
        store,
        "eng-batch-1",
        _state(batch=None),
    )

    assert ids == ("asset-a",), ids
    assert source == "model_prioritisation", source


def test_a_priority_on_an_unready_target_does_not_select_every_ready_asset(
    monkeypatch,
) -> None:
    ledger = _obligation_on("http://a.test/login.php")
    monkeypatch.setattr(
        obligation_runtime, "obligation_ledger_from_events", lambda events: ledger
    )
    store = _Store()
    store.events = [
        SimpleNamespace(
            event_type="stage1.prioritisation.recorded",
            payload={
                "items": [
                    {
                        "unit": "http://outside.test/",
                        "priority": "high",
                        "reason": "The model prioritised a target outside readiness.",
                        "evidence_refs": ["evidence-a"],
                        "validation": {"tools": ["curl_http_probe"], "gate": "open_mode"},
                    }
                ]
            },
        )
    ]

    ids, source = _stage2_eligible_selection(
        store,
        "eng-batch-1",
        _state(batch=None),
    )

    assert ids == (), ids
    assert source == "model_prioritisation_no_eligible_target", source
