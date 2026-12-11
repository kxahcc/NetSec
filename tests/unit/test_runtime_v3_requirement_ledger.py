from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "docs" / "runtime-v3-contracts" / "requirement-ledger.json"
ALLOWED = {"proposed", "ready", "in_progress", "blocked", "verified", "deferred"}
SCOPES = {"kernel", "adapter", "product", "live"}


def test_runtime_v3_requirement_ledger_is_well_formed() -> None:
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))

    assert ledger["schema_version"] == "netsec.runtime_v3_requirement_ledger/1"
    assert ledger["phase_status"] in {"blocked", "passed"}
    requirements = ledger["requirements"]
    ids = [row["requirement_id"] for row in requirements]
    assert len(ids) == len(set(ids))
    for row in requirements:
        assert row["status"] in ALLOWED, row
        assert row["verification_scope"] in SCOPES, row
        assert row["design_section"].strip(), row
        assert isinstance(row["tests"], list)
        assert isinstance(row["evidence"], list)
        for evidence in row["evidence"]:
            assert (ROOT / evidence).exists(), (row["requirement_id"], evidence)
        if row["status"] == "verified":
            assert row["tests"], row["requirement_id"]
            for test_path in row["tests"]:
                assert (ROOT / test_path).is_file(), (row["requirement_id"], test_path)
        if row["blocking"] and str(row["phase"]).startswith("8"):
            assert row["verification_scope"] in {"product", "live"}, row


def test_phase_05_cannot_claim_completion_with_blocking_requirements() -> None:
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))

    unverified = [
        row["requirement_id"]
        for row in ledger["requirements"]
        if row["blocking"] and row["status"] != "verified"
    ]
    if unverified:
        assert ledger["phase_status"] != "passed"
        assert ledger["phase_blockers"]

