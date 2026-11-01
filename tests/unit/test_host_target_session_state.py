from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_control_plane.host_target_session import (  # noqa: E402
    build_initial_host_target_state,
    latest_host_target_state,
)
from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
    _is_host_graph_runtime_task,
)


def _host_run():
    hypothesis = SimpleNamespace(
        hypothesis_id="hyp-sqli",
        claim_code="sqli",
        claim="id is injectable",
        target_binding="http://target.test/item?id=1",
        why=("differential response",),
        evidence_criteria=("stable boolean difference",),
        falsification_criteria=("identical baseline and probe",),
        suggested_probes=("sqlmap_safe_probe",),
        required_depth="l3",
        evidence_refs=(),
    )
    candidate = SimpleNamespace(
        finding_id="finding-login",
        category="auth",
        channel_type="login",
        title="Login endpoint is reachable",
        url="http://target.test/login.php",
        param="username",
        method="POST",
        evidence_refs=(),
    )
    handoff = SimpleNamespace(
        target=SimpleNamespace(
            asset_id="asset-1",
            url="http://target.test/login.php",
            host="target.test",
            ip="127.0.0.1",
            port=80,
            service="http",
        ),
        scope_snapshot=SimpleNamespace(
            snapshot_id="scope-1",
            engagement_id="eng-1",
            objectives="Validate an unknown custom vulnerability class.",
            proof_channels=(),
        ),
        risk_mode=SimpleNamespace(value="open_mode"),
        approved_asset_ids=("asset-1",),
        service_findings=({"service": "http"},),
        attack_paths=(),
        asm_hypotheses=(hypothesis,),
        hypotheses=(candidate,),
        evidence_refs=(),
        chain_evidence_refs=(),
    )
    return SimpleNamespace(
        engagement_id="eng-1",
        mission_id="mission-1",
        run_id="run-1",
        handoff=handoff,
    )


def test_initial_state_preserves_unknown_hypotheses_and_target_context() -> None:
    state = build_initial_host_target_state(_host_run(), task=None)

    assert state.target == "http://target.test/login.php"
    assert state.risk_mode == "open_mode"
    assert len(state.obligations) == 2
    assert {
        row["claim_class"] for row in state.obligations.values()
    } == {"sqli", "auth"}
    assert state.target_state["service_findings"] == [{"service": "http"}]


def test_latest_checkpoint_is_scoped_to_its_host_run() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        host_run_id="run-1",
        target="http://target.test/",
        phase_label="validate",
        turn_index=4,
    )
    events = (
        SimpleNamespace(
            engagement_id="eng-1",
            run_id="run-other",
            event_type="host.agent_turn.completed",
            payload={"state": state.model_copy(update={"host_run_id": "run-other"}).model_dump()},
        ),
        SimpleNamespace(
            engagement_id="eng-1",
            run_id="run-1",
            event_type="host.agent_turn.completed",
            payload={"state": state.model_dump()},
        ),
    )

    loaded = latest_host_target_state(
        events,
        engagement_id="eng-1",
        run_id="run-1",
    )

    assert loaded is not None
    assert loaded.turn_index == 4
    assert loaded.phase_label == "validate"


def test_target_loop_task_is_never_classified_as_legacy_host_graph_work() -> None:
    task = {
        "host_run_id": "run-1",
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "observe",
            "host_target_loop": True,
        },
    }

    assert _is_host_graph_runtime_task(task) is False
