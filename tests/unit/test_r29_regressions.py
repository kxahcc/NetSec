from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
for sub in (
    "packages/contracts",
    "services/agent-framework",
    "services/api",
):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane import agent_runtime  # noqa: E402
from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    _observed_urls_from_tool_output,
)
from netsec_control_plane.app import (  # noqa: E402
    _reset_host_target_state_for_recovery,
    _rearm_host_target_run_agent,
    _coerce_web_surface_service_observations,
)
from netsec_v2_contracts import HostRunStatus  # noqa: E402
from netsec_agent_framework.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_control_plane.app_helpers import (  # noqa: E402
    bind_operator_test_identities_for_web_probe,
    _tool_call_count_from_events,
)
from netsec_control_plane.reporting import (  # noqa: E402
    _capability_usage_summary,
    _process_stats_section,
    _process_timeline_section,
)
from netsec_control_plane.recovery import _llm_usage  # noqa: E402


def test_stage1_relation_aliases_are_normalized_instead_of_silently_dropped() -> None:
    assessment = _coerce_web_surface_service_observations(
        {
            "relations": [
                {
                    "from": "https://app.test/login.php",
                    "to": "https://app.test/index.php",
                    "type": "redirects_to",
                    "evidence_refs": ["ev_tool_session_1"],
                }
            ]
        },
        resolve_asset_id=lambda value: {
            "https://app.test/login.php": "asset_url_login",
            "https://app.test/index.php": "asset_url_index",
        }.get(value, ""),
        resolve_evidence_ref=lambda value: (
            {
                "evidence_id": value,
                "stage": "web_asset",
                "target_binding": {"asset_id": "asset_url_login"},
                "artifact_uri": "artifacts/session.json",
                "evidence_type": "session",
            }
            if value == "ev_tool_session_1"
            else None
        ),
    )

    relation = assessment["relations"][0]
    assert relation["from_asset_id"] == "asset_url_login"
    assert relation["to_asset_id"] == "asset_url_index"
    assert relation["relation_type"] == "redirects_to"
    assert relation["relation_id"].startswith("asset_relation_")
    assert relation["evidence_refs"][0]["evidence_id"] == "ev_tool_session_1"


def test_recovery_usage_derives_uncached_tokens_when_provider_omits_them() -> None:
    usage = _llm_usage(
        (
            SimpleNamespace(
                event_type="agent_runtime.model_call_completed",
                event_id="model-1",
                created_at=datetime(2026, 11, 4),
                payload={
                    "usage": {
                        "prompt_tokens": 1_000,
                        "completion_tokens": 100,
                        "cached_prompt_tokens": 800,
                    }
                },
            ),
        )
    )

    assert usage.totals["cached_prompt_tokens"] == 800
    assert usage.totals["uncached_prompt_tokens"] == 200


def test_recovery_usage_does_not_report_unobserved_tokens_as_zero() -> None:
    usage = _llm_usage(
        (
            SimpleNamespace(
                event_type="agent_runtime.tool_loop_turn_recorded",
                event_id="turn-1",
                created_at=datetime(2026, 11, 4),
                payload={"metadata": {}},
            ),
        )
    )

    assert usage.totals == {}
    assert usage.count == 0
    assert usage.recent == ()


def test_doctype_namespace_cannot_become_the_base_for_relative_links() -> None:
    observed = _observed_urls_from_tool_output(
        {
            "summary": (
                '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
                '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">'
                '<html xmlns="http://www.w3.org/1999/xhtml">'
                '<link rel="stylesheet" href="css/login.css">'
            ),
            "command": ["curl", "http://127.0.0.1:9100/login.php"],
        },
        {"url": "http://127.0.0.1:9100/login.php"},
    )

    assert "http://127.0.0.1:9100/css/login.css" in observed
    assert not any("w3.org" in value for value in observed)


def test_capability_metrics_count_tool_specific_events_and_host_batches() -> None:
    events = (
        SimpleNamespace(
            event_type="agent_runtime.tool_call_completed",
            payload={"tool_id": "resource_read"},
        ),
        SimpleNamespace(
            event_type="agent_runtime.tool_call_completed",
            payload={
                "tool_id": "knowledge_search",
                "metadata": {"knowledge_tool_id": "knowledge_search"},
            },
        ),
        SimpleNamespace(
            event_type="host.tool_batch.completed",
            payload={
                "recent_results": [
                    {"tool_id": "resource_read", "status": "success"},
                    {"tool_id": "skill_load", "status": "completed"},
                    {"tool_id": "knowledge_search", "status": "success"},
                ]
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.context_assembled",
            payload={
                "knowledge_hits": [
                    {"source": {"source_id": "owasp-testing-guide"}},
                    {"source": {"source_id": "portswigger-methodology"}},
                ]
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_execution_envelope_loaded",
            payload={
                "execution_envelope": {
                    "context_refs": {
                        "state_refs": {
                            "knowledge_refs": ["default.credentials.generic"]
                        }
                    }
                }
            },
        ),
    )

    summary = _capability_usage_summary(events)
    assert summary["resource_read_count"] == 2
    assert summary["knowledge_retrieved_count"] == 3
    assert summary["skills_selected_count"] == 1
    assert summary["tool_call_completed_count"] == 5


def test_process_stats_attributes_host_target_tool_batches_to_stage2() -> None:
    section = _process_stats_section(
        (
            SimpleNamespace(
                event_type="host.tool_batch.completed",
                payload={
                    "recent_results": [
                        {"tool_id": "curl_http_probe", "status": "success"},
                        {"tool_id": "tool_search", "status": "success"},
                    ]
                },
            ),
        )
    )
    row = next(item for item in section.items if item["stage"] == "stage2_host")
    assert row["tool_call_count"] == 2


def test_process_stats_does_not_recount_cumulative_host_results() -> None:
    section = _process_stats_section(
        (
            SimpleNamespace(
                event_id="batch-1",
                event_type="host.tool_batch.completed",
                payload={
                    "recent_results": [
                        {"call_id": "call-1", "tool_id": "curl_http_probe"},
                        {"call_id": "call-2", "tool_id": "resource_read"},
                    ]
                },
            ),
            SimpleNamespace(
                event_id="batch-2",
                event_type="host.tool_batch.completed",
                payload={
                    "recent_results": [
                        {"call_id": "call-2", "tool_id": "resource_read"},
                        {"call_id": "call-3", "tool_id": "curl_http_probe"},
                    ]
                },
            ),
        )
    )
    row = next(item for item in section.items if item["stage"] == "stage2_host")
    assert row["tool_call_count"] == 3


def test_process_timeline_uses_persistent_host_turns() -> None:
    section = _process_timeline_section(
        (
            SimpleNamespace(
                event_type="host.agent_turn.completed",
                created_at=datetime.fromisoformat("2026-11-02T21:00:00+00:00"),
                payload={"turn_index": 1},
            ),
            SimpleNamespace(
                event_type="host.agent_turn.completed",
                created_at=datetime.fromisoformat("2026-11-02T21:01:30+00:00"),
                payload={"turn_index": 2},
            ),
        ),
        response_language="zh-CN",
    )

    row = next(item for item in section.items if item["stage"] == "host_agent_turn")
    assert row["count"] == 2
    assert "完成" in row["statuses"]
    assert row["duration"] == "1 分 30 秒"


def test_host_tool_metrics_dedupe_replayed_results_and_count_failures() -> None:
    row = {
        "call_id": "call-1",
        "tool_id": "resource_read",
        "status": "success",
    }
    failed = {
        "call_id": "call-2",
        "tool_id": "kali_bash_exec",
        "status": "failed",
    }
    summary = _capability_usage_summary(
        (
            SimpleNamespace(
                event_type="host.tool_batch.completed",
                payload={"recent_results": [row, failed]},
            ),
            SimpleNamespace(
                event_type="host.tool_batch.completed",
                payload={"recent_results": [row]},
            ),
        )
    )

    assert summary["tool_call_completed_count"] == 1
    assert summary["tool_call_failed_count"] == 1
    assert summary["resource_read_count"] == 1


def test_resource_read_audit_and_tool_event_count_one_capability_call() -> None:
    summary = _capability_usage_summary(
        (
            SimpleNamespace(
                event_type="agent_runtime.resource_read",
                payload={"uri": "artifacts/evidence.txt", "status": "ok"},
            ),
            SimpleNamespace(
                event_type="agent_runtime.tool_call_completed",
                payload={"tool_id": "resource_read", "call_id": "call-read-1"},
            ),
        )
    )

    assert summary["resource_read_count"] == 1


def test_flow_tool_count_dedupes_cumulative_host_snapshots() -> None:
    first = {
        "call_id": "call-1",
        "tool_id": "curl_http_probe",
        "status": "success",
    }
    second = {
        "call_id": "call-2",
        "tool_id": "tool_search",
        "status": "success",
    }
    count = _tool_call_count_from_events(
        (
            SimpleNamespace(
                event_id="evt-started",
                event_type="agent_runtime.tool_call_started",
                payload={},
            ),
            SimpleNamespace(
                event_id="evt-host-1",
                event_type="host.tool_batch.completed",
                payload={"recent_results": [first]},
            ),
            SimpleNamespace(
                event_id="evt-host-2",
                event_type="host.tool_batch.completed",
                payload={"recent_results": [first, second]},
            ),
        )
    )

    assert count == 3


def test_failed_host_run_wins_over_cancelled_closure_tasks(monkeypatch) -> None:
    task = agent_runtime.AgentRuntimeTask(
        task_id="host-stage.run.run_agent",
        engagement_id="eng-r29",
        mission_id="mission-host",
        conversation_id="conversation-host",
        graph_run_id="graph-host",
        agent_role="host_pentest",
        title="Host target",
        objective="test target",
        status="cancelled",
        phase="observe",
        worker_kind="host_pentest",
        host_run_id="host-run-r29",
        session_id="conversation-host",
        metadata={"host_target_loop": True},
    )
    sessions = agent_runtime._sessions_from_tasks(
        engagement_id="eng-r29",
        tasks=(task,),
        host_runs=(
            SimpleNamespace(
                run_id="host-run-r29",
                status=SimpleNamespace(value="failed"),
            ),
        ),
        events=(),
        role_profiles=(),
        context_window=agent_runtime._lightweight_context_window(),
    )

    assert sessions[0].status == "failed"


def test_host_resume_clears_only_terminal_target_state_latches() -> None:
    terminal = HostTargetLoopState(
        engagement_id="eng-r29",
        host_run_id="host-run-r29",
        target="http://target.test/",
        turn_index=31,
        terminal_status="failed",
        loop_condition="execute_tools",
        pending_tool_calls=[
            {"tool_id": "curl_http_probe", "arguments": {}}
        ],
        hypotheses=[{"id": "hyp-1", "claim": "candidate"}],
        evidence_refs=["ev-1"],
        model_usage={"calls": 2, "prompt_tokens": 100},
        budget={
            "tool_calls_used": 1,
            "failure_reason": "old_failure",
            "max_turns": 32,
            "max_tool_calls": 256,
        },
    )
    saved: dict = {}
    store = SimpleNamespace(
        get_host_target_state=lambda _engagement, _run: terminal.model_dump(
            mode="json"
        ),
        save_host_target_state=lambda _engagement, _run, state: saved.update(state),
    )

    resumed = _reset_host_target_state_for_recovery(
        engagement_id="eng-r29",
        record=SimpleNamespace(
            run_id="host-run-r29",
            resume_checkpoint_id="checkpoint-1",
        ),
        active_store=store,
    )

    assert resumed is not None
    assert saved["terminal_status"] == ""
    assert saved["loop_condition"] == ""
    assert saved["pending_tool_calls"] == []
    assert saved["hypotheses"] == terminal.hypotheses
    assert saved["evidence_refs"] == terminal.evidence_refs
    assert saved["model_usage"] == terminal.model_usage
    assert saved["budget"]["tool_calls_used"] == 1
    assert saved["budget"]["max_turns"] == 63
    assert saved["budget"]["max_tool_calls"] == 257
    assert saved["budget"]["resume_count"] == 1
    assert "failure_reason" not in saved["budget"]
    assert saved["budget"]["terminal_recovery"] == {
        "authority": "operator_checkpoint_resume",
        "from_terminal_status": "failed",
        "from_revision": 31,
        "checkpoint_id": "checkpoint-1",
        "recovered_at": saved["budget"]["last_resumed_at"],
    }


def test_host_resume_reopens_only_a_truthful_partial_finished_state() -> None:
    terminal = HostTargetLoopState(
        engagement_id="eng-r193-partial",
        host_run_id="host-run-r193-partial",
        target="http://target.test/",
        turn_index=115,
        terminal_status="finished",
        evidence_refs=["ev-keep"],
        budget={
            "tool_calls_used": 193,
            "max_turns": 96,
            "max_tool_calls": 256,
            "effective_turn_limit": 128,
            "completion_mode": "truthful_partial_finish",
            "completion_blocking_debt_count": 20,
            "terminal_guard_finished_partial": True,
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 112,
            "proof_budget_handoff_reason": "proof_turn_budget_exhausted",
            "max_settlement_turns": 16,
        },
    )
    saved: dict = {}
    store = SimpleNamespace(
        get_host_target_state=lambda _engagement, _run: terminal.model_dump(
            mode="json"
        ),
        save_host_target_state=lambda _engagement, _run, state: saved.update(state),
    )

    resumed = _reset_host_target_state_for_recovery(
        engagement_id="eng-r193-partial",
        record=SimpleNamespace(
            run_id="host-run-r193-partial",
            resume_checkpoint_id="checkpoint-r193",
        ),
        active_store=store,
    )

    assert resumed is not None
    assert saved["terminal_status"] == ""
    assert saved["evidence_refs"] == ["ev-keep"]
    assert saved["budget"]["tool_calls_used"] == 193
    assert saved["budget"]["terminal_recovery"]["from_terminal_status"] == "finished"
    assert saved["budget"]["terminal_recovery"]["finished_partial"] is True
    assert saved["budget"]["finished_partial_recovery"]["blocking_debt_count"] == 20
    assert "settlement_mode" not in saved["budget"]
    assert "proof_budget_handoff_done" not in saved["budget"]
    assert "completion_mode" not in saved["budget"]
    assert saved["budget"]["max_turns"] >= 179
    assert saved["budget"]["max_tool_calls"] >= 577
    assert "transient_failure_recovery" not in saved["budget"]
    assert json.loads(saved["transcript"][-1]["content"])["kind"] == (
        "truthful_partial_recovery_resume"
    )

    completed = terminal.model_copy(
        update={
            "budget": {
                "tool_calls_used": 193,
                "max_turns": 96,
                "max_tool_calls": 256,
                "completion_mode": "coverage_complete",
            }
        }
    )
    completed_saved: dict = {}
    completed_store = SimpleNamespace(
        get_host_target_state=lambda _engagement, _run: completed.model_dump(
            mode="json"
        ),
        save_host_target_state=lambda _engagement, _run, state: completed_saved.update(
            state
        ),
    )

    completed_resumed = _reset_host_target_state_for_recovery(
        engagement_id="eng-r193-partial",
        record=SimpleNamespace(
            run_id="host-run-r193-partial",
            resume_checkpoint_id="checkpoint-r193",
        ),
        active_store=completed_store,
    )

    assert completed_resumed is not None
    assert "terminal_recovery" not in completed_saved["budget"]
    assert "finished_partial_recovery" not in completed_saved["budget"]


def test_host_resume_after_proof_handoff_does_not_reopen_proof_budget() -> None:
    terminal = HostTargetLoopState(
        engagement_id="eng-r29-proof",
        host_run_id="host-run-r29-proof",
        target="http://target.test/",
        turn_index=40,
        terminal_status="cancelled",
        budget={
            "tool_calls_used": 110,
            "max_turns": 36,
            "max_tool_calls": 256,
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "max_settlement_turns": 6,
        },
    )
    saved: dict = {}
    store = SimpleNamespace(
        get_host_target_state=lambda _engagement, _run: terminal.model_dump(mode="json"),
        save_host_target_state=lambda _engagement, _run, state: saved.update(state),
    )

    resumed = _reset_host_target_state_for_recovery(
        engagement_id="eng-r29-proof",
        record=SimpleNamespace(
            run_id="host-run-r29-proof",
            resume_checkpoint_id="checkpoint-proof",
        ),
        active_store=store,
    )

    assert resumed is not None
    assert saved["budget"]["max_turns"] == 36
    assert saved["budget"]["max_tool_calls"] == 256
    assert saved["budget"]["proof_budget_handoff_done"] is True
    assert saved["budget"]["settlement_mode"] is True


def test_host_resume_reopens_transient_target_unreachable_budget() -> None:
    terminal = HostTargetLoopState(
        engagement_id="eng-r29-transient",
        host_run_id="host-run-r29-transient",
        target="http://target.test/",
        turn_index=3,
        terminal_status="budget_exhausted",
        budget={
            "tool_calls_used": 4,
            "max_turns": 96,
            "max_tool_calls": 256,
            "exhausted_reason": "target_unreachable",
            "terminal_reason": "target_unreachable",
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 96,
            "proof_budget_handoff_reason": "target_unreachable",
            "settlement_mode": True,
            "settlement_model_calls_used": 1,
            "settlement_model_call_limit": 1,
            "target_unreachable": True,
            "target_unreachable_streak": 3,
        },
    )
    saved: dict = {}
    store = SimpleNamespace(
        get_host_target_state=lambda _engagement, _run: terminal.model_dump(mode="json"),
        save_host_target_state=lambda _engagement, _run, state: saved.update(state),
    )

    resumed = _reset_host_target_state_for_recovery(
        engagement_id="eng-r29-transient",
        record=SimpleNamespace(
            run_id="host-run-r29-transient",
            resume_checkpoint_id="checkpoint-transient",
        ),
        active_store=store,
    )

    assert resumed is not None
    assert saved["terminal_status"] == ""
    for key in (
        "exhausted_reason",
        "terminal_reason",
        "proof_budget_handoff_done",
        "proof_budget_handoff_turn",
        "proof_budget_handoff_reason",
        "settlement_mode",
        "settlement_model_calls_used",
        "settlement_model_call_limit",
        "target_unreachable",
        "target_unreachable_streak",
    ):
        assert key not in saved["budget"]
    assert saved["budget"]["max_turns"] >= 35
    assert saved["budget"]["max_tool_calls"] >= 260
    assert saved["budget"]["transient_failure_recovery"]["reason"] == "target_unreachable"
    assert (
        saved["budget"]["transient_failure_recovery"]["checkpoint_id"]
        == "checkpoint-transient"
    )


def test_host_resume_resets_stale_contract_repair_generation() -> None:
    terminal = HostTargetLoopState(
        engagement_id="eng-r29-repair",
        host_run_id="host-run-r29-repair",
        target="http://target.test/",
        turn_index=14,
        terminal_status="budget_exhausted",
        evidence_refs=["ev-keep"],
        transcript=[
            {"role": "assistant", "content": '{"decision":"execute_tools","tool_calls":[{"tool_id":"resource_read"}]}' },
            {"role": "tool", "tool_call_id": "call-keep", "content": '{"status":"success"}' },
            {
                "role": "user",
                "content": '{"kind":"host_target_contract_repair","error":"execute_tools requires at least one tool call"}',
            },
        ],
        budget={
            "tool_calls_used": 20,
            "failure_reason": "contract_repair_loop_no_progress",
            "exhausted_reason": "contract_repair_loop_no_progress",
            "model_contract_failures": 2,
            "consecutive_model_contract_failures": 3,
            "model_contract_failure_signature": "execute_tools_without_calls",
            "tool_action_contract_repair_attempts": 2,
            "contract_repair_without_tools": True,
            "contract_repair_ledger_fingerprint": "stale-ledger",
            "contract_repair_cycles_without_ledger_progress": 3,
            "coverage_disposition": "partial_after_contract_repair_no_ledger_progress",
        },
    )
    saved: dict = {}
    store = SimpleNamespace(
        get_host_target_state=lambda _engagement, _run: terminal.model_dump(mode="json"),
        save_host_target_state=lambda _engagement, _run, state: saved.update(state),
    )

    resumed = _reset_host_target_state_for_recovery(
        engagement_id="eng-r29-repair",
        record=SimpleNamespace(
            run_id="host-run-r29-repair",
            resume_checkpoint_id="checkpoint-repair",
        ),
        active_store=store,
    )

    assert resumed is not None
    assert saved["terminal_status"] == ""
    assert saved["evidence_refs"] == ["ev-keep"]
    assert saved["transcript"][-1]["role"] == "tool"
    assert saved["budget"]["tool_calls_used"] == 20
    for key in (
        "failure_reason",
        "exhausted_reason",
        "model_contract_failures",
        "consecutive_model_contract_failures",
        "model_contract_failure_signature",
        "tool_action_contract_repair_attempts",
        "contract_repair_without_tools",
        "contract_repair_ledger_fingerprint",
        "contract_repair_cycles_without_ledger_progress",
        "coverage_disposition",
    ):
        assert key not in saved["budget"]
    assert saved["context_metrics"][-1]["kind"] == "recovery_contract_repair_reset"
    assert saved["context_metrics"][-1]["contract_repair_tail_removed"] == 1


def test_host_resume_rearm_clears_stale_failure_blockers(monkeypatch) -> None:
    task = SimpleNamespace(
        task_id="task-host-run-agent",
        status="blocked",
        metadata={
            "target_agent_task": True,
            "host_target_loop": True,
            "host_target_loop_status": "failed",
            "failure_category": "model_contract_repair_exhausted",
        },
        lease=SimpleNamespace(status="released"),
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-1",
    )
    captured: dict = {}

    monkeypatch.setattr(
        "netsec_control_plane.app._host_target_run_agent_task",
        lambda *_args, **_kwargs: task,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app.emit_control_plane_event",
        lambda _store, _engagement_id, **payload: captured.update(payload),
    )

    _rearm_host_target_run_agent(
        engagement_id="eng-rearm",
        record=SimpleNamespace(
            run_id="host-rearm",
            status=HostRunStatus.RUNNING,
            mission_id="mission-1",
            conversation_id="conversation-1",
            graph_run_id="graph-1",
        ),
        actor_id="operator",
        reason="resume checkpoint",
        active_model_config_store=object(),
        active_store=object(),
    )

    update = captured["payload"]["update"]
    assert update["status"] == "ready"
    assert update["blockers"] == []
    assert update["metadata"]["host_target_loop_status"] == ""
    assert update["metadata"]["failure_category"] == ""
    assert update["metadata"]["reflection_required"] is False


def test_host_resume_rearm_clears_a_stale_released_lease(monkeypatch) -> None:
    task = SimpleNamespace(
        task_id="task-host-run-agent",
        status="ready",
        metadata={
            "target_agent_task": True,
            "host_target_loop": True,
            "host_target_loop_status": "",
        },
        lease=SimpleNamespace(status="released"),
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-1",
    )
    captured: dict = {}

    monkeypatch.setattr(
        "netsec_control_plane.app._host_target_run_agent_task",
        lambda *_args, **_kwargs: task,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app.emit_control_plane_event",
        lambda _store, _engagement_id, **payload: captured.update(payload),
    )

    _rearm_host_target_run_agent(
        engagement_id="eng-rearm-ready",
        record=SimpleNamespace(
            run_id="host-rearm-ready",
            status=HostRunStatus.RUNNING,
            mission_id="mission-1",
            conversation_id="conversation-1",
            graph_run_id="graph-1",
        ),
        actor_id="operator",
        reason="remote reboot",
        active_model_config_store=object(),
        active_store=object(),
    )

    update = captured["payload"]["update"]
    assert update["status"] == "ready"
    assert update["lease"] is None
    assert update["metadata"]["host_target_rearm_reason"] == "remote reboot"


def test_stage1_bootstrap_uses_an_operator_registered_identity(monkeypatch) -> None:
    calls: list[dict] = []

    def fake_run_form_login(**kwargs):
        calls.append(kwargs)
        return {
            "origin": kwargs["target"],
            "outcome": "established",
            "reason": "",
            "attempts_used": 1,
            "session_id": "browser-session-1",
        }

    monkeypatch.setattr(
        "netsec_control_plane.web_login_service.run_form_login",
        fake_run_form_login,
    )
    identity = SimpleNamespace(
        identity_id="identity-1",
        label="dvwa-test-user",
        kind="login",
        target="http://127.0.0.1:9100/login.php",
        username="admin",
        secret="password",
        extra={},
    )
    runtime = SimpleNamespace(
        active_test_identity_store=SimpleNamespace(list=lambda _engagement: (identity,)),
        active_browser_session_store=object(),
        active_store=object(),
    )

    result = bind_operator_test_identities_for_web_probe(
        "eng-r29",
        (
            SimpleNamespace(
                asset_type="url",
                value="http://127.0.0.1:9100/login.php",
            ),
        ),
        runtime=runtime,
    )

    assert result[0]["session_id"] == "browser-session-1"
    assert calls[0]["credentials"][0]["username"] == "admin"
    assert "password" not in calls[0]["credentials"][0]["why"]
