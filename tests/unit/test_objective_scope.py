"""The objective contract is parsed once and consumed by every layer."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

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


def test_structured_scope_accepts_target_specific_classes() -> None:
    scope = ObjectiveScope.parse(
        {
            "objective": "Validate the target-specific state machine flaw.",
            "required_categories": ["prototype_pollution"],
            "prerequisite_categories": ["auth"],
            "excluded_categories": ["xss", "csrf"],
        }
    )

    assert scope.structured is True
    assert scope.explicit is True
    assert scope.required_categories == {"prototype_pollution"}
    assert scope.execution_categories == {"prototype_pollution", "auth"}
    assert scope.completion_categories == {"prototype_pollution"}
    assert scope.allows_execution("xss") is False


def test_json_objective_scope_uses_the_same_contract() -> None:
    payload = json.dumps(
        {
            "required_classes": ["custom_desync"],
            "prerequisite_classes": ["auth"],
        }
    )
    scope = ObjectiveScope.parse(payload)

    assert scope.structured is True
    assert scope.required_categories == {"custom_desync"}
    assert scope.prerequisite_categories == {"auth"}


def test_negative_only_objective_stays_general_with_exclusions() -> None:
    scope = ObjectiveScope.parse("Do not test XSS or CSRF.")

    assert scope.explicit is False
    assert scope.required_categories == set()
    assert scope.execution_categories is None
    assert scope.completion_categories is None
    assert scope.allows_execution("sqli") is True
    assert scope.allows_execution("xss") is False


def test_general_assessment_does_not_treat_authorized_session_as_auth_scope() -> None:
    scope = ObjectiveScope.parse(
        "Authorized black-box security assessment of a Web application. "
        "Start with comprehensive recon and asset-surface mapping, then "
        "continue into a separate Host/Web target session. Prove findings "
        "with bound evidence; do not assume answers."
    )

    assert scope.explicit is False
    assert scope.required_categories == set()
    assert scope.execution_categories is None
    assert scope.completion_categories is None


def test_authenticated_surfaces_are_context_not_auth_only_authorization() -> None:
    scope = ObjectiveScope.parse(
        "Discover the complete reachable web application surface, test sibling "
        "and authenticated surfaces, continue beyond the first accepted finding, "
        "and produce an evidence-backed report."
    )

    assert scope.explicit is False
    assert scope.required_categories == set()
    assert scope.execution_categories is None
    assert scope.completion_categories is None


def test_authenticated_session_can_be_a_prerequisite_for_another_requested_class() -> None:
    scope = ObjectiveScope.parse(
        "Use an authenticated session to test SQL injection with bound evidence."
    )

    assert scope.required_categories == {"sql_injection"}
    assert "auth" not in scope.required_categories
    assert scope.execution_categories == {"sqli"}


def test_surface_names_are_not_misread_as_requested_vulnerability_classes() -> None:
    scope = ObjectiveScope.parse(
        "The login page, /upload/ endpoint and /exec/ route are in scope. "
        "Assess the application and demonstrate only evidence-backed results."
    )

    assert scope.explicit is False
    assert scope.required_categories == set()


def test_chinese_negation_is_supported() -> None:
    scope = ObjectiveScope.parse("只验证 SQL injection，不测试 XSS 和 CSRF。")

    assert scope.required_categories == {"sql_injection"}
    assert {"xss", "csrf"} <= scope.excluded_categories


def test_chinese_vulnerability_names_become_structured_requirements() -> None:
    scope = ObjectiveScope.parse(
        "覆盖 SQLi、命令注入、文件上传、文件包含、XSS、CSRF 等适用类别。"
    )

    assert scope.required_categories == {
        "sql_injection",
        "command_injection",
        "file_upload",
        "path_traversal",
        "xss",
        "csrf",
    }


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


def test_structured_scope_applies_without_free_text() -> None:
    key = ObligationKey.build(
        domain="web",
        unit_kind="endpoint",
        claim_class="custom_desync",
        endpoint="http://target.test/",
    )
    ledger = ObligationLedger(
        records={
            "obligation:custom": ObligationRecord(
                obligation_id="obligation:custom",
                key=key,
                origin="hypothesis",
            )
        }
    )
    scope = ObjectiveScope.parse(
        {"required_categories": ["custom_desync"]}
    )

    scoped = scope_obligation_ledger(ledger, scope)

    assert set(scoped.records) == {"obligation:custom"}
    assert scoped.records["obligation:custom"].status == "pending"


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
