from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_domain_contract import (  # noqa: E402
    TargetGraph,
    TargetRelation,
)
from netsec_agent_framework.host_preflight import build_host_preflight_report  # noqa: E402
from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    _synchronize_target_graph,
)


def _state() -> HostTargetLoopState:
    return HostTargetLoopState(
        engagement_id="eng-preflight",
        host_run_id="run-preflight",
        target="https://app.target.test/",
        obligations={
            "obligation:novel": {
                "id": "obligation:novel",
                "claim_class": "novel_workflow_effect",
                "effect_kind": "state_change",
                "target": "https://app.target.test/change",
                "status": "testing",
            }
        },
    )


def test_valid_typed_state_passes_preflight() -> None:
    state = _state()
    _synchronize_target_graph(state)

    report = build_host_preflight_report(state, strict=True)

    assert report.passed is True
    assert report.error_count == 0
    assert report.metrics["resource_count"] >= 1
    assert report.metrics["obligation_count"] == 1


def test_preflight_rejects_dangling_graph_edges() -> None:
    state = _state()
    state.target_graph = TargetGraph(
        relations=(
            TargetRelation(
                relation_id="relation:dangling",
                source_id="missing:source",
                target_id="missing:target",
                kind="reaches",
            ),
        )
    )

    report = build_host_preflight_report(state, strict=True)

    assert report.passed is False
    assert {issue.code for issue in report.issues} >= {
        "dangling_relation_source",
        "dangling_relation_target",
    }


def test_preflight_rejects_terminal_evidence_outside_the_ledger() -> None:
    state = _state()
    _synchronize_target_graph(state)
    state.obligations["obligation:novel"].update(
        {
            "status": "accepted",
            "evidence_refs": ["ev_missing"],
        }
    )

    report = build_host_preflight_report(state, strict=True)

    assert report.passed is False
    assert "unknown_terminal_evidence" in {issue.code for issue in report.issues}


def test_preflight_rejects_an_accepted_finding_that_never_became_a_finding() -> None:
    state = _state()
    _synchronize_target_graph(state)
    state.evidence_refs = ["ev-novel"]
    state.evidence_index = {
        "ev-novel": {
            "tool_id": "http_state_change_workflow",
            "target_binding": {"url": "https://app.target.test/change"},
        }
    }
    state.obligations["obligation:novel"].update(
        {
            "claim_class": "file_upload",
            "claim_kind": "finding",
            "target": "https://app.target.test/upload",
            "method": "POST",
            "parameter": "file",
            "status": "accepted",
            "evidence_refs": ["ev-novel"],
            "report_fields": {},
        }
    )

    report = build_host_preflight_report(state, strict=True)

    assert report.passed is False
    assert "accepted_finding_without_finding" in {
        issue.code for issue in report.issues
    }


def test_preflight_rejects_an_active_mechanism_without_identity() -> None:
    state = _state()
    _synchronize_target_graph(state)
    state.obligations["obligation:novel"] = {
        "id": "obligation:novel",
        "target": "https://app.target.test/change",
        "status": "testing",
    }

    report = build_host_preflight_report(state, strict=True)

    assert report.passed is False
    assert "mechanism_without_identity" in {issue.code for issue in report.issues}
