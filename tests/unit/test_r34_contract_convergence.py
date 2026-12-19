from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_legacy_v2_runtime.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    validate_agent_decision_turn,
)
from netsec_control_plane.app_helpers import (  # noqa: E402
    _analytics_task_rows,
    _engagement_run_analytics_payload,
)
from netsec_legacy_v2_runtime.host_target_projection import (  # noqa: E402
    HostTargetObligationProjection,
    _budget,
    _merge_target_state_obligations,
)
from netsec_control_plane.input_coverage import build_input_coverage  # noqa: E402
from netsec_legacy_v2_runtime.obligation_projection import (  # noqa: E402
    host_target_obligation_projection,
)
from netsec_control_plane.reporting import _writer_coverage_readings  # noqa: E402
from netsec_control_plane.recovery import _llm_usage  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _knowledge_tool_usage_metadata,
)
import netsec_control_plane.app as control_plane_app  # noqa: E402


def test_knowledge_usage_is_read_from_the_durable_result_preview() -> None:
    envelope = {
        "result_preview": json.dumps(
            {
                "result": {
                    "hits": [
                        {
                            "source": {"source_id": "kb_methodology"},
                            "citation": {"source_id": "kb_methodology"},
                        },
                        {
                            "source_id": "kb_dvwa",
                        },
                    ]
                }
            }
        )
    }

    metadata = _knowledge_tool_usage_metadata("knowledge_search", envelope)

    assert metadata["knowledge_hit_count"] == 2
    assert metadata["knowledge_source_ids"] == [
        "kb_methodology",
        "kb_dvwa",
    ]


def test_analytics_applies_task_updated_and_released_status() -> None:
    events = (
        SimpleNamespace(
            event_type="agent_runtime.task_created",
            payload={
                "task": {
                    "task_id": "task.report.writer.1",
                    "worker_kind": "report_writer",
                    "status": "running",
                }
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_updated",
            payload={
                "task_id": "task.report.writer.1",
                "update": {"status": "completed"},
            },
        ),
    )

    rows = _analytics_task_rows(events)

    assert rows["task.report.writer.1"]["status"] == "completed"


def test_failed_target_loop_publishes_terminal_status_and_model_usage() -> None:
    events = (
        SimpleNamespace(
            event_type="host.agent_turn.completed",
            payload={
                "terminal_status": "",
                "turn_index": 20,
                "obligations": [
                    {
                        "id": "obligation:one",
                        "status": "pending",
                    }
                ],
                "model_usage": {"calls": 20},
                "budget": {"tool_calls_used": 30},
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.tool_loop_turn_recorded",
            payload={
                "host_run_id": "run-1",
                "status": "failed",
            },
        ),
    )

    readings = _writer_coverage_readings(ledger=None, events=events)

    assert readings["host_target_terminal_status"] == "failed"
    assert readings["host_target_model_call_count"] == 20
    assert readings["host_target_tool_call_count"] == 30


def test_writer_readings_prefer_newest_host_workboard_over_older_snapshot() -> None:
    """A report snapshot on an older turn must not hide newer Host state.

    R147 canonical state reached turn 22 / 26 model calls. The scorecard
    projected turn 17 / 21 calls because the newest event had no
    ``report_snapshot`` while an older turn did.
    """

    older_with_snapshot = SimpleNamespace(
        event_type="host.agent_turn.completed",
        payload={
            "turn_index": 17,
            "terminal_status": "",
            "obligations": [{"id": "obligation:open", "status": "pending"}],
            "model_usage": {"calls": 21},
            "budget": {"tool_calls_used": 70},
            "report_snapshot": {"schema_version": "netsec.host_report_snapshot/1"},
        },
    )
    newest_without_snapshot = SimpleNamespace(
        event_type="host.agent_turn.completed",
        payload={
            "turn_index": 22,
            "terminal_status": "failed",
            "obligations": [{"id": "obligation:open", "status": "pending"}],
            "model_usage": {"calls": 26},
            "budget": {"tool_calls_used": 80},
        },
    )

    readings = _writer_coverage_readings(
        ledger=None,
        events=(older_with_snapshot, newest_without_snapshot),
    )

    assert readings["host_target_turn_count"] == 22
    assert readings["host_target_model_call_count"] == 26
    assert readings["host_target_tool_call_count"] == 80


def test_contract_repair_terminal_is_not_collapsed_to_generic_failed() -> None:
    events = (
        SimpleNamespace(
            event_type="host.session.finished",
            payload={
                "host_run_id": "run-contract",
                "terminal_status": "contract_repair_exhausted",
                "completion_status": "contract_repair_exhausted",
                "turn_index": 12,
                "obligations": [
                    {
                        "id": "obligation:open",
                        "status": "not_attempted",
                    }
                ],
                "model_usage": {"calls": 12},
                "budget": {"tool_calls_used": 20},
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.tool_loop_turn_recorded",
            payload={
                "host_run_id": "run-contract",
                "status": "failed",
            },
        ),
    )

    readings = _writer_coverage_readings(ledger=None, events=events)

    assert readings["host_target_terminal_status"] == "contract_repair_exhausted"


def test_host_recovery_usage_reads_model_call_events() -> None:
    event = SimpleNamespace(
        event_type="agent_runtime.model_call_completed",
        event_id="ev-model-1",
        created_at=SimpleNamespace(isoformat=lambda: "2026-11-03T00:00:00+00:00"),
        payload={
            "provider": "deepseek_official",
            "model": "deepseek-flash",
            "route": "primary",
            "duration_ms": 1200,
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 100,
                "cached_prompt_tokens": 800,
                "uncached_prompt_tokens": 200,
                "total_tokens": 1100,
            },
        },
    )

    usage = _llm_usage((event,))

    assert usage.count == 1
    assert usage.totals["total_tokens"] == 1100
    assert usage.totals["cached_prompt_tokens"] == 800
    assert usage.last_route["provider"] == "deepseek_official"


def test_host_mission_obligation_projection_does_not_reuse_recon_rows() -> None:
    session = SimpleNamespace(
        host_run_id="host-1",
        target="http://target/",
        status="failed",
        phase="validate",
        registered_obligation_count=5,
        open_obligation_count=5,
        obligations=(
            SimpleNamespace(
                claim_id="obligation:objective:target_review",
                claim_class="target_review",
                claim_kind="coverage",
                target="http://target/",
                status="pending",
                evidence_refs=("ev-review",),
                missing=(),
                reason="",
            ),
            SimpleNamespace(
                claim_id="obligation:hypothesis:sqli",
                claim_class="sqli",
                claim_kind="finding",
                target="http://target/item?id=1",
                status="testing",
                evidence_refs=("ev-sqli",),
                missing=(),
                reason="",
            ),
        ),
    )

    projection = host_target_obligation_projection(
        session,
        engagement_id="eng-1",
        event_count=20,
    )

    assert projection["summary"]["obligation_total"] == 2
    assert projection["summary"]["open_obligation_count"] == 2
    assert projection["summary"]["by_domain"] == {"host": 2}
    assert projection["summary"]["accepted_surface_fact_count"] == 0
    assert projection["host_target_session"]["status"] == "failed"
    assert all(not row["name"] for row in projection["obligations"])
    assert {row["status"] for row in projection["obligations"]} == {
        "interrupted"
    }
    assert all(
        row["reason"] == "host_session_failed"
        for row in projection["obligations"]
    )
    assert {
        row["obligation_id"] for row in projection["obligations"]
    } == {
        "obligation:objective:target_review",
        "obligation:hypothesis:sqli",
    }


def test_candidate_report_rows_keep_their_evidence_pointer() -> None:
    readable = control_plane_app._readable_results_dossier(
        {
            "project_name": "DVWA",
            "confirmed_count": 0,
            "candidate_count": 1,
            "highest_risk": "medium",
            "targets": ["http://target/"],
            "scope": {},
            "verified_findings": [],
            "candidate_findings": [
                {
                    "title": "candidate",
                    "category": "sqli",
                    "risk_level": "medium",
                    "target": "http://target/item?id=1",
                    "param": "id",
                    "method": "GET",
                    "evidence_ids": ["ev-candidate"],
                    "verification_summary": "Need a differential response.",
                }
            ],
            "observations": [],
            "judgement_rows": [],
            "proof_channels": [],
            "submission_rows": [],
            "evidence_number_map": {"ev-candidate": 7},
            "workspace_state": {},
        }
    )

    candidate = readable["候选发现与观察"][0]
    assert candidate["证据引用"] == "证据 7"
    assert candidate["方法"] == "GET"


def test_target_state_obligation_canonicalizes_ledger_alias() -> None:
    ledger_row = HostTargetObligationProjection(
        claim_id="H-SQLI-1",
        claim_class="unclassified",
        claim_kind="coverage",
        target="http://target/vulnerabilities/sqli/",
        status="not_attempted",
        missing=("platform_judgement",),
    )
    state = SimpleNamespace(
        target="http://target/",
        obligations={
            "obligation:hypothesis:H-SQLI-1": {
                "id": "obligation:hypothesis:H-SQLI-1",
                "source_hypothesis_id": "H-SQLI-1",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "target": "http://target/vulnerabilities/sqli/",
                "status": "accepted",
                "evidence_refs": ["ev-1"],
            }
        },
    )

    rows = _merge_target_state_obligations((ledger_row,), state)

    assert len(rows) == 1
    assert rows[0].claim_id == "obligation:hypothesis:H-SQLI-1"
    assert rows[0].status == "accepted"


def test_finish_is_rejected_until_a_discovered_input_is_disposed() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        host_run_id="host-1",
        target="http://target/",
        target_state={
            "candidate_surfaces": [
                {
                    "surface_id": "upload-1",
                    "claim_class": "file_upload",
                    "target": "http://target/upload",
                    "method": "POST",
                    "parameter": "uploaded",
                }
            ]
        },
        objective_scope={"non_claim_classes": []},
        obligations={},
    )

    update, decision = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "reason": "investigation appears complete",
        },
    )

    assert decision == ""
    assert update.loop_condition == ""
    assert update.budget["finish_coverage_rejections"] == 1
    feedback = json.loads(update.transcript[-1]["content"])
    assert feedback["kind"] == "finish_rejected"
    assert feedback["remaining"][0]["parameter"] == "uploaded"


def test_runtime_projection_uses_the_configured_supervisor_route(
    monkeypatch,
) -> None:
    role_status = SimpleNamespace(
        configured=True,
        provider="deepseek_official",
        model="deepseek-flash",
    )
    captured: dict[str, object] = {}

    def fake_flow(*args, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(current_phase="host_run_review")

    monkeypatch.setattr(control_plane_app, "_build_flow_state", fake_flow)
    monkeypatch.setattr(
        control_plane_app,
        "build_agent_runtime_snapshot",
        lambda **kwargs: SimpleNamespace(**kwargs),
    )
    store = SimpleNamespace(
        get_role_status=lambda role: role_status,
        list_role_statuses=lambda: (role_status,),
    )

    snapshot = control_plane_app.build_current_engagement_agent_runtime(
        engagement_id="eng-1",
        engagement=SimpleNamespace(engagement_id="eng-1"),
        assets=(),
        assessment=None,
        host_runs=(),
        events=(),
        active_model_config_store=store,
    )

    assert captured["model_provider"] is role_status
    assert snapshot.flow_state.current_phase == "host_run_review"


def test_direct_report_writer_is_running_and_not_claimable_on_creation(
    monkeypatch,
) -> None:
    appended: list[dict[str, object]] = []

    class Store:
        def list_host_runs(self, engagement_id):
            return (SimpleNamespace(status="succeeded"),)

        def list_events(self, engagement_id):
            return ()

        def append_event(self, engagement_id, **kwargs):
            appended.append({"engagement_id": engagement_id, **kwargs})
            return SimpleNamespace(event_id=f"evt-{len(appended)}")

    class NoopThread:
        def __init__(self, *args, **kwargs):
            self.args = args
            self.kwargs = kwargs

        def start(self):
            return None

    runtime = SimpleNamespace(
        active_store=Store(),
        report_writer_single_flight={},
        report_writer_single_flight_guard=threading.Lock(),
    )
    monkeypatch.setattr(
        control_plane_app,
        "current_engagement_agent_runtime",
        lambda *args, **kwargs: SimpleNamespace(tasks=()),
    )
    monkeypatch.setattr(
        control_plane_app,
        "_report_draft_watermark",
        lambda *args, **kwargs: "watermark-1",
    )
    monkeypatch.setattr(control_plane_app.threading, "Thread", NoopThread)

    control_plane_app._enqueue_report_writer(
        "eng-1",
        actor_id="test",
        runtime=runtime,
    )

    created = next(
        row
        for row in appended
        if row["event_type"] == "agent_runtime.task_created"
    )
    task = created["payload"]["task"]
    assert task["status"] == "running"
    assert task["metadata"]["execution_owner"] == "control_plane_direct"
    assert task["metadata"]["report_writer_direct_launch"] is True


def test_host_hypothesis_marks_its_input_as_tested() -> None:
    event = SimpleNamespace(
        event_type="host.agent_turn.completed",
        payload={
            "input_points": [
                {
                    "endpoint": "http://target/vulnerabilities/sqli/",
                    "method": "POST",
                    "location": "body",
                    "name": "id",
                }
            ],
            "hypotheses": [
                {
                    "target": "http://target/vulnerabilities/sqli/",
                    "method": "POST",
                    "parameter": "id",
                    "evidence_refs": ["ev-1"],
                }
            ],
        },
    )

    coverage = build_input_coverage((event,))

    assert coverage["discovered_count"] == 1
    assert coverage["tested_count"] == 1
    assert coverage["untested_count"] == 0


def test_login_capability_covers_form_inputs_and_ignores_submit_buttons() -> None:
    event = SimpleNamespace(
        event_type="host.tool_batch.completed",
        payload={
            "input_points": [
                {
                    "endpoint": "http://target/login.php",
                    "method": "POST",
                    "location": "body",
                    "name": "username",
                },
                {
                    "endpoint": "http://target/login.php",
                    "method": "POST",
                    "location": "body",
                    "name": "user_token",
                },
            ],
            "recent_results": [
                {
                    "tool_id": "web_login_form",
                    "status": "success",
                    "request_arguments": {"target": "http://target/login.php"},
                    "evidence_refs": ["ev-login"],
                }
            ],
        },
    )
    query_event = SimpleNamespace(
        event_type="web_surface.assessed",
        payload={
            "urls": ["http://target/search?q=test&submit=Submit"]
        },
    )

    coverage = build_input_coverage((event, query_event))

    assert coverage["discovered_count"] == 3
    assert coverage["tested_count"] == 3
    assert {row["param"] for row in coverage["tested"]} == {
        "q",
        "username",
        "user_token",
    }


def test_host_budget_derives_cost_when_provider_usage_omits_it() -> None:
    run_id = "host-1"
    event = SimpleNamespace(
        event_type="agent_runtime.model_call_completed",
        run_id=run_id,
        payload={
            "provider": "deepseek_official",
            "model": "deepseek-flash",
            "usage": {
                "prompt_tokens": 1000,
                "cached_prompt_tokens": 400,
                "completion_tokens": 200,
            },
        },
    )

    budget = _budget((event,), run_id=run_id, experiments=())

    assert budget.model_calls == 1
    assert budget.cost_usd > 0


def test_stage_filter_applies_to_task_table_and_totals_together() -> None:
    events = tuple(
        SimpleNamespace(
            event_type="agent_runtime.task_created",
            payload={
                "task": {
                    "task_id": f"task-{kind}",
                    "worker_kind": kind,
                    "status": "completed",
                }
            },
        )
        for kind in ("web_surface", "host_pentest")
    )

    payload = _engagement_run_analytics_payload(events, stage="stage1_asm")

    assert [row["worker_kind"] for row in payload["by_worker_kind"]] == [
        "web_surface"
    ]
    assert payload["totals"]["task_count"] == 1
