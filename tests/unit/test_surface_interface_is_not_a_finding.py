"""A surface "interface" is inventory, not a vulnerability (F71).

r22 published two confirmed findings: ``info_disclosure`` (an anonymous
``/CHANGELOG.md``) and ``login_interface`` (``/login.php`` answered 200 with a
CSRF field).  The second one is not a vulnerability at all -- and it got there
through a structural hole: an unknown class token plus a ``finding_id`` was
enough to file a surface row as a finding.

The rule pinned here is generic: the platform's own *surface* vocabulary settles
the kind first, so "an interface exists" can only ever be an observation.  What
might be wrong with that interface still has to be claimed as a class by a
producer that says so.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.judgement_ledger import (  # noqa: E402
    CLAIM_KIND_FINDING,
    CLAIM_KIND_OBSERVATION,
    STATUS_ACCEPTED,
    ledger_from_events,
    infer_claim_kind,
)


def test_a_login_interface_is_an_observation_even_with_a_finding_id() -> None:
    assert (
        infer_claim_kind(
            {
                "claim": "login form answered 200 with a CSRF field",
                "category": "login_interface",
                "finding_id": "finding_httpx_login-interface_70fc1e13210f036b",
            }
        )
        == CLAIM_KIND_OBSERVATION
    )


def test_an_admin_interface_is_an_observation() -> None:
    assert infer_claim_kind({"category": "admin_interface"}) == CLAIM_KIND_OBSERVATION


def test_auth_surface_and_target_review_are_not_findings() -> None:
    assert (
        infer_claim_kind({"category": "authentication_surface"})
        == CLAIM_KIND_OBSERVATION
    )
    assert infer_claim_kind({"category": "target_review"}) == CLAIM_KIND_OBSERVATION


def test_unauthenticated_reachability_is_an_observation_shape() -> None:
    assert (
        infer_claim_kind(
            {"category": "auth", "claim": "the application root answered over HTTP"},
            shape="unauthenticated_reachable",
        )
        == CLAIM_KIND_OBSERVATION
    )


def test_a_real_class_is_still_a_finding() -> None:
    assert infer_claim_kind({"category": "sqli", "finding_id": "f1"}) == CLAIM_KIND_FINDING


def test_an_accepted_interface_never_returns_an_accepted_finding() -> None:
    class _Event:
        def __init__(self, payload: dict) -> None:
            self.event_type = "agent_runtime.tool_loop_turn_recorded"
            self.payload = payload
            self.created_at = "2026-09-17T04:37:00Z"

    ledger = ledger_from_events(
        (
            _Event(
                {
                    "task_id": "task-judge",
                    "status": "completed",
                    "metadata": {"target_phase": "host_evidence_judge"},
                    "evidence_judgements": [
                        {
                            "channel_id": "finding_httpx_login-interface_70fc1e13210f036b",
                            "claim": "200 login form with user_token CSRF field",
                            "category": "login_interface",
                            "evidence_ref": "ev_tool_login_1",
                            "target": "http://target.test/login.php",
                            "status": "confirmed",
                        }
                    ],
                }
            ),
        )
    )

    record = ledger.record_for_claim("finding_httpx_login-interface_70fc1e13210f036b")
    assert record is not None
    assert record.status == STATUS_ACCEPTED
    assert record.claim_kind == CLAIM_KIND_OBSERVATION
    assert record.accepted_finding is False
    assert ledger.accepted_finding_claim_ids() == frozenset()
