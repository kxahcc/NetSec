from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "docs" / "runtime-v3-contracts" / "requirement-ledger.json"
AUDIT = ROOT / "docs" / "runtime-v3-contracts" / "20-production-readiness-audit.md"


def test_product_phase_cannot_hide_unresolved_production_blockers() -> None:
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    by_id = {row["requirement_id"]: row for row in ledger["requirements"]}
    blockers = tuple(ledger["phase_blockers"])

    assert ledger["phase_status"] == "passed"
    assert blockers == ()
    assert all(
        row["status"] == "verified"
        for row in ledger["requirements"]
        if row["blocking"]
    )
    for requirement_id in blockers:
        assert requirement_id in by_id
        assert by_id[requirement_id]["blocking"] is True
        assert by_id[requirement_id]["status"] != "verified"


def test_production_audit_names_the_required_execution_gaps() -> None:
    source = AUDIT.read_text(encoding="utf-8").casefold()
    normalized = " ".join(source.split())

    for required in (
        "scope authority",
        "terminal authority",
        "lifecycle and recovery",
        "single-writer lease",
        "resource and cache ratchet",
        "execution environment and mcp",
        "capability packs",
        "approval contract",
        "frontend controls",
        "atomic task binding",
        "artifact delivery",
        "event schema durability",
        "judge audit identity",
    ):
        assert required in source
    for stale in (
        "default product execution path does not yet satisfy",
        "those are missing",
        "approvals lack scope hash and expiry",
        "is defined in the model but is not stored",
    ):
        assert stale not in normalized


def test_routing_holdout_cannot_be_reported_as_real_capability_proof() -> None:
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    row = next(
        item
        for item in ledger["requirements"]
        if item["requirement_id"] == "V3-P8-ROUTING-HOLDOUT"
    )

    assert "fake-tool" in row["notes"].casefold()
    assert "not evidence that the real domain tools work" in row["notes"].casefold()
