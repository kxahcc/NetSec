from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SERVICE_PY = list(ROOT.rglob("services/**/*.py"))


def _read(name: str) -> str:
    path = ROOT / name
    return path.read_text(encoding="utf-8")


def test_host_stage_event_consumers_accept_both_event_types() -> None:
    app = _read("services/api/netsec_control_plane/app.py")
    helpers = _read("services/api/netsec_control_plane/app_helpers.py")
    bridge = _read("services/api/netsec_control_plane/agent_framework_bridge.py")
    for text in (app, helpers, bridge):
        for match in re.finditer(r'["\']agent_runtime\.host_stage_node_executed["\']', text):
            start = max(0, match.start() - 320)
            end = min(len(text), match.end() + 320)
            window = text[start:end]
            if 'event_type="agent_runtime.host_stage_node_executed"' in window:
                continue
            if "agent_framework.service_handler_executed" not in window:
                line = text.count("\n", 0, match.start()) + 1
                raise AssertionError(f"host stage event consumer missing service_handler fallback near line {line}")


def test_web_surface_tools_use_correct_json_flags() -> None:
    web_surface = _read("services/web-intel-agent/netsec_web_intel_agent/web_surface.py")
    assert 'argv=("cdncheck", "-i", host, "-jsonl")' in web_surface
    # Probes may append authenticated-session arguments after the fixed flags
    # (``*session_args``), so assert the machine-readable output contract rather
    # than an exact tuple.
    assert 'argv=("katana", "-u", url, "-jsonl", "-silent"' in web_surface
    assert 'naabu_ports = ("-port", str(exact_port)) if exact_port else ("-top-ports", "100")' in web_surface
    assert 'nmap_ports = ("-p", str(exact_port)) if exact_port else ("--top-ports", "100")' in web_surface
    assert 'argv=("tlsx", "-json", "-silent")' in web_surface


def test_fanout_waiting_metadata_is_read_and_written() -> None:
    app = _read("services/api/netsec_control_plane/app.py")
    writes = app.count("awaiting_fanout_subagents")
    reads = len(re.findall(r'\.get\("awaiting_fanout_subagents"\)', app))
    assert writes >= 2, "awaiting_fanout_subagents must be written and checked"
    assert reads >= 3, "awaiting_fanout_subagents must be consumed by host state/coordinator/run-status paths"


def test_stage1_runtime_barrier_does_not_treat_deferred_as_terminal() -> None:
    bridge = _read("services/api/netsec_control_plane/agent_framework_bridge.py")
    block = re.search(
        r"def _graph_runtime_nodes_have_unfinished_tasks\(.*?(?=\ndef )",
        bridge,
        flags=re.S,
    )
    assert block is not None
    body = block.group(0)
    assert '"completed", "cancelled"' in body
    assert '"deferred"' not in body
    assert '"blocked"' not in body
    assert '"failed"' not in body


def test_host_stage_metadata_has_no_dead_skip_flags() -> None:
    app = _read("services/api/netsec_control_plane/app.py")
    assert "skip_projection" not in app
    assert "skip_reflection" not in app
    assert "skip_agent_action_candidate" not in app


def test_host_stage_execution_patch_preserves_attack_channels() -> None:
    app = _read("services/api/netsec_control_plane/app.py")
    assert '"attack_channels": [dict(item) for item in state.attack_channels]' in app


def test_global_host_pentest_waits_for_terminal_host_runs() -> None:
    bridge = _read("services/api/netsec_control_plane/agent_framework_bridge.py")
    assert 'host_runs_terminal' in bridge
    assert 'terminal_host_run_count >= host_run_count' in bridge
    assert 'host_runs=fresh_host_runs' in bridge
    assert 'HostRunStatus.SUCCEEDED' in bridge


def test_worker_pool_defaults_leave_capacity_for_host_run() -> None:
    models = _read("services/api/netsec_control_plane/app_models.py")
    assert 'max_tasks: int = Field(default=4, ge=1, le=16)' in models
    assert 'max_active_leases: int = Field(default=8, ge=1, le=64)' in models


def test_web_validation_has_repair_budget_escape() -> None:
    app = _read("services/api/netsec_control_plane/app.py")
    assert 'web_repair_budget_exceeded' in app
    assert 'coverage_downgraded' in app
    assert '"web_attack_channel_review"' in app
    assert 'web_repair_budget_exceeded and not web_refs:' in app
    assert 'downgrade_web_validation_to_evidence_only' in app
    assert 'generic_proof_repair_budget_exceeded' in app
    assert 'downgrade_proof_node_to_evidence_only' in app
    assert 'terminal_markers' in app
    assert 'evidence_judge_repair_budget_exceeded' in app
    assert 'coverage_unresolved_after_repair_budget' in app
    assert '_host_stage_node_failed_repair_visits' in app
    assert '"host_report_recovery"' in app
    assert '"host_repair_reflection"' in app


def test_run_agent_status_does_not_complete_while_node_pending() -> None:
    helpers = _read("services/api/netsec_control_plane/app_helpers.py")
    assert 'latest_node_status != "completed"' in helpers


def test_worker_plan_prioritizes_host_run_agent() -> None:
    daemon = _read("services/api/netsec_control_plane/agent_worker_daemon.py")
    assert 'base_capacity = max(0, max_parallel - active_lane_count - len(active_run_ids))' in daemon
    assert 'max_workers=max(4, max_parallel + 2)' in daemon
    assert 'host_stage_run_agent' in daemon


def test_service_handler_turn_cap_is_bounded() -> None:
    runner = _read("services/api/netsec_control_plane/agent_worker_runner.py")
    assert 'service_handler_or_host_stage' in runner
    assert 'auto_continue_count >= 1' in runner


def test_transient_llm_retry_is_bounded() -> None:
    runner = _read("services/api/netsec_control_plane/agent_worker_runner.py")
    assert 'model_call_transient_retry_count' in runner
    assert 'transient_retry_count < 5' in runner
    assert '"model_call_transient_retry_count": transient_retry_count + 1' in runner


def test_target_selection_uses_actual_host_runs_not_stale_state() -> None:
    bridge = _read("services/api/netsec_control_plane/agent_framework_bridge.py")
    assert 'existing_host_runs = tuple(store.list_host_runs(engagement_id))' in bridge
    assert 'if effective_selected and not existing_host_runs:' in bridge
    assert 'or _latest_selected_target_ids(' in bridge
    assert '_durable_selected_target_ids(global_state, store)' in bridge
    # The direct call became the single lane-entry helper, which also enforces "one
    # host run per target" -- the invariant this test is about.  The helper is the
    # only place allowed to call the handoff, so the assertion follows it.
    assert '_ensure_host_lane_run(' in bridge
    assert 'handoff_fn=host_handoff_fn' in bridge
    assert 'host_handoff_fn(effective_selected' not in bridge


def test_target_selection_no_longer_materializes_host_handoff_worker() -> None:
    bridge = _read("services/api/netsec_control_plane/agent_framework_bridge.py")
    block = re.search(
        r"elif call\.node_id == \"decide\":.*?(?=\n    elif )",
        bridge,
        flags=re.S,
    )
    assert block is not None
    assert 'worker_kind="host_handoff"' not in block.group(0)
    assert "_RuntimeTaskSpec(" not in block.group(0)


def test_deterministic_handoff_fails_closed_on_empty_run_list() -> None:
    bridge = _read("services/api/netsec_control_plane/agent_framework_bridge.py")
    # The fail-closed behaviour moved into the lane-entry helper, which names the
    # reason it could not start a run instead of returning an empty tuple.
    assert 'host_lane_handoff_returned_no_runs' in bridge
    assert '_gap("host_lane_handoff_unavailable")' in bridge
    # Every failing path hands its token back through one seam; a silent empty tuple
    # would be the shape this test exists to forbid.
    assert "return (), token" in bridge


def test_deterministic_handoff_writes_host_run_ids_to_state_patch() -> None:
    bridge = _read("services/api/netsec_control_plane/agent_framework_bridge.py")
    assert 'state_patch["selected_target_ids"] = list(effective_global_state.selected_target_ids)' in bridge
    assert 'state_patch["host_run_ids"] = list(handoff_host_run_ids)' in bridge
