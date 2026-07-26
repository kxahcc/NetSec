from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import FlowEvalRequest, create_app, run_flow_eval_scenario  # noqa: E402
from netsec_control_plane.cli import main as control_plane_main  # noqa: E402


def test_flow_eval_domain_to_host_handoff_dry_run_passes() -> None:
    result = run_flow_eval_scenario(
        FlowEvalRequest(
            root_domain="Example.Test.",
            discovered_subdomains=("WWW.Example.Test.",),
            include_katana=True,
            include_nuclei_safe=True,
        )
    )

    assert result.status == "passed"
    assert result.mutation_mode == "isolated_in_memory"
    assert result.metrics["asset_count"] == 1
    assert result.metrics["planned_command_count"] >= 3
    assert "web_surface.assessed" in result.event_types
    step_ids = {step.step_id for step in result.steps}
    assert {
        "scope_snapshot",
        "candidate_ingestion",
        "preapproval_gate",
        "web_surface_dry_run",
        "stage2_handoff_prepare",
    } <= step_ids

    handoff_step = next(step for step in result.steps if step.step_id == "stage2_handoff_prepare")
    assert handoff_step.artifacts["execution_backend"] == "langgraph_agent_worker"
    assert handoff_step.artifacts["graph_entrypoint"] == "host_context_bootstrap"
    assert handoff_step.artifacts["handoff_id"]
    assert handoff_step.artifacts["run_id"]
    assert handoff_step.artifacts["target"]["asset_id"]
    assert handoff_step.artifacts["service_finding_count"] >= 0


def test_flow_eval_api_runs_isolated_without_polluting_control_plane_store() -> None:
    client = TestClient(create_app())

    response = client.post(
        "/flow-evals:run",
        json={
            "scenario": "domain_to_host_handoff_dry_run",
            "engagement_id": "eval-api",
            "root_domain": "example.test",
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "passed"
    assert payload["mutation_mode"] == "isolated_in_memory"
    assert payload["metrics"]["host_run_count"] == 1

    engagements = client.get("/engagements")
    assert engagements.status_code == 200
    assert engagements.json()["engagements"] == []


def test_flow_eval_cli_prints_structured_json_and_exits_zero(capsys) -> None:  # type: ignore[no-untyped-def]
    exit_code = control_plane_main(
        [
            "--run-flow-eval",
            "domain_to_host_handoff_dry_run",
            "--flow-eval-root-domain",
            "example.test",
            "--flow-eval-subdomain",
            "www.example.test",
        ]
    )

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert payload["status"] == "passed"
    assert payload["scenario"] == "domain_to_host_handoff_dry_run"
