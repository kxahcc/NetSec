"""The objective contract is parsed once and consumed by every layer."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.objective_scope import ObjectiveScope  # noqa: E402
from netsec_control_plane.obligations import (  # noqa: E402
    ObligationKey,
    ObligationLedger,
    ObligationRecord,
)
from netsec_control_plane.objective_scope import scope_obligation_ledger  # noqa: E402
from netsec_control_plane.objective_scope import evaluate_objective_outcome  # noqa: E402


def test_targeted_sqli_objective_separates_proof_prerequisite_and_exclusions() -> None:
    scope = ObjectiveScope.parse(
        "Prove SQL injection on DVWA with exact input identity and traceable evidence. "
        "Authentication is only a prerequisite. "
        "Do not test XSS, CSRF, file upload, or other unrelated classes."
    )

    assert scope.explicit is True
    assert scope.required_categories == {"sql_injection"}
    assert scope.prerequisite_categories == {"auth"}
    assert {"xss", "csrf", "file_upload"} <= scope.excluded_categories
    assert scope.execution_categories == {"sqli", "auth"}
    assert scope.completion_categories == {"sqli"}
    assert scope.allows_execution("sql_injection") is True
    assert scope.allows_execution("auth") is True
    assert scope.allows_execution("xss") is False
    assert scope.allows_completion("sql_injection") is True
    assert scope.allows_completion("auth") is False


def test_negative_only_objective_stays_general_with_exclusions() -> None:
    scope = ObjectiveScope.parse("Do not test XSS or CSRF.")

    assert scope.explicit is False
    assert scope.required_categories == set()
    assert scope.execution_categories is None
    assert scope.completion_categories is None
    assert scope.allows_execution("sqli") is True
    assert scope.allows_execution("xss") is False


def test_chinese_negation_is_supported() -> None:
    scope = ObjectiveScope.parse("只验证 SQL injection，不测试 XSS 和 CSRF。")

    assert scope.required_categories == {"sql_injection"}
    assert {"xss", "csrf"} <= scope.excluded_categories


def test_positive_and_negative_categories_can_share_one_sentence() -> None:
    scope = ObjectiveScope.parse("Prove SQL injection and do not test XSS.")

    assert scope.required_categories == {"sql_injection"}
    assert scope.excluded_categories == {"xss"}


def test_completion_ledger_drops_prerequisites_and_terminalizes_out_of_scope() -> None:
    def record(category: str) -> ObligationRecord:
        key = ObligationKey.build(
            domain="web",
            unit_kind="endpoint",
            claim_class=category,
            endpoint=f"http://target.test/{category}",
        )
        return ObligationRecord(
            obligation_id=f"obligation:{category}",
            key=key,
            origin="enumeration",
        )

    ledger = ObligationLedger(
        records={
            "obligation:sqli": record("sqli"),
            "obligation:auth": record("auth"),
            "obligation:xss": record("xss"),
        }
    )
    scope = ObjectiveScope.parse(
        "Prove SQL injection. Authentication is only a prerequisite. "
        "Do not test XSS or other unrelated classes."
    )

    scoped = scope_obligation_ledger(ledger, scope)

    assert set(scoped.records) == {"obligation:sqli", "obligation:xss"}
    assert scoped.records["obligation:sqli"].status == "pending"
    assert scoped.records["obligation:xss"].status == "not_attempted"
    assert scoped.records["obligation:xss"].reason == "objective_out_of_scope:xss"
    assert scoped.records["obligation:xss"].terminal is True


def test_objective_outcome_separates_achieved_from_merely_terminal() -> None:
    def record(category: str, *, accepted: bool = False) -> ObligationRecord:
        key = ObligationKey.build(
            domain="web",
            unit_kind="endpoint",
            claim_class=category,
            endpoint=f"http://target.test/{category}",
        )
        return ObligationRecord(
            obligation_id=f"obligation:{category}",
            key=key,
            status="accepted" if accepted else "pending",
            evidence_refs=("ev:sqli",) if accepted else (),
            origin="judgement" if accepted else "enumeration",
        )

    scope = ObjectiveScope.parse(
        "Prove SQL injection. Authentication is only a prerequisite. "
        "Do not test XSS or other unrelated classes."
    )
    open_ledger = ObligationLedger(records={"obligation:sqli": record("sqli")})
    terminal_ledger = ObligationLedger(
        records={"obligation:sqli": record("sqli")}
    )
    terminal_ledger.records["obligation:sqli"].status = "refuted"
    terminal_ledger.records["obligation:sqli"].counterexample = {"value": "none"}
    achieved_ledger = ObligationLedger(
        records={"obligation:sqli": record("sqli", accepted=True)}
    )

    assert evaluate_objective_outcome(open_ledger, scope).status == "inconclusive"
    assert evaluate_objective_outcome(terminal_ledger, scope).status == "not_achieved"
    achieved = evaluate_objective_outcome(achieved_ledger, scope)
    assert achieved.status == "achieved"
    assert achieved.accepted_by_category == {"sqli": 1}
