from pathlib import Path

from agent.core.models import AppConfig, LabConfig, LLMConfig, RunConfig, Scope
from agent.core.run_state import RunIntent
from agent.storage.session import SessionStore


def test_session_store_writes_transcript_snapshots_and_checkpoints(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run-1", "run-1")
    intent = RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130")

    store.record_start(
        config={"mode": "safe_recon"},
        intent=intent,
        scope=Scope(("192.168.78.130",)),
        tools=[],
        system_prompt="system",
    )
    store.record_turn(
        {
            "step_index": 1,
            "phase": "port_discovery",
            "pending_actions": ["scan"],
            "last_control_action": "continue",
            "last_control_reason": "need evidence",
        }
    )
    checkpoint_path = store.write_checkpoint(
        {
            "event": "tool:nmap_service_scan",
            "phase": "port_discovery",
            "step_index": 1,
            "pending_actions": ["scan"],
            "last_control_action": "continue",
            "last_control_reason": "need evidence",
            "run_state": {"run_id": "run-1", "intent": intent.__dict__},
        }
    )

    index = store.load_session_index()
    transcript = store.load_transcript()
    latest = store.load_latest_checkpoint()

    assert index["turn_count"] == 1
    assert index["checkpoint_count"] == 1
    assert index["resume_ready"] is True
    prompt_snapshot = store.load_snapshot("prompt.json")
    assert prompt_snapshot["system_prompt"] == "system"
    assert prompt_snapshot["cache_design"]["kind"] == "append_only_transcript_cache_design_v1"
    assert transcript[0]["event_type"] == "session_start"
    assert any(entry["event_type"] == "turn" for entry in transcript)
    assert any(entry["event_type"] == "checkpoint" for entry in transcript)
    assert latest is not None
    assert latest["checkpoint_path"] == str(checkpoint_path)
    assert store.load_checkpoint("checkpoint-0001")["checkpoint_id"] == "checkpoint-0001"
    assert store.is_latest_checkpoint("checkpoint-0001") is True
    assert store.verify_snapshots()["ok"] is True


def test_session_store_identifies_non_latest_checkpoint(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run-checkpoints", "run-checkpoints")
    intent = RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130")
    first = store.write_checkpoint(
        {
            "event": "attack_surface_selection_branch",
            "phase": "rce_confirmation",
            "step_index": 3,
            "run_state": {"run_id": "run-checkpoints", "intent": intent.__dict__},
        }
    )
    second = store.write_checkpoint(
        {
            "event": "impact_goal_selection_branch",
            "phase": "impact_validation",
            "step_index": 4,
            "run_state": {"run_id": "run-checkpoints", "intent": intent.__dict__},
        }
    )

    assert first.exists()
    assert second.exists()
    assert store.is_latest_checkpoint("checkpoint-0001") is False
    assert store.is_latest_checkpoint("checkpoint-0002") is True
    assert store.is_latest_checkpoint(first) is False
    assert store.is_latest_checkpoint(second) is True


def test_session_store_operator_branch_checkpoints_are_append_only(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run-branch", "run-branch")
    intent = RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130")
    first = store.write_checkpoint(
        {
            "event": "attack_surface_selection_branch",
            "phase": "rce_confirmation",
            "step_index": 10,
            "run_state": {"run_id": "run-branch", "intent": intent.__dict__},
        }
    )
    second = store.write_checkpoint(
        {
            "event": "attack_surface_selection_branch",
            "phase": "rce_confirmation",
            "step_index": 11,
            "run_state": {"run_id": "run-branch", "intent": intent.__dict__},
        }
    )

    assert first != second
    assert first.exists()
    assert second.exists()
    assert store.load_checkpoint(first)["step_index"] == 10
    assert store.load_checkpoint(second)["step_index"] == 11
    assert store.load_latest_checkpoint()["checkpoint_id"] == "checkpoint-0002"


def test_session_store_records_llm_metadata_and_hashes(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run-2", "run-2")
    config = AppConfig(
        lab=LabConfig(name="test-runtime", manifest=None),
        run=RunConfig(mode="safe_recon", output_dir=Path(tmp_path / "runs"), require_human_gate_for=("rce",)),
        scope=Scope(("192.168.78.130",)),
        llm=LLMConfig(
            provider="deepseek_official",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            model="deepseek-v4-pro",
            auth_env="DEEPSEEK_API_KEY",
        ),
    )
    intent = RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130")

    store.record_start(
        config=config,
        intent=intent,
        scope=Scope(("192.168.78.130",)),
        tools=[],
        system_prompt="system",
    )

    index = store.load_session_index()
    metadata = store.load_snapshot("metadata.json")

    assert index["llm_provider"] == "deepseek_official"
    assert index["llm_model"] == "deepseek-v4-pro"
    assert len(index["metadata_snapshot_sha256"]) == 64
    assert metadata is not None
    assert metadata["llm_provider"] == "deepseek_official"
    assert "config.json" in metadata["snapshot_hashes"]


def test_session_store_tracks_llm_usage_snapshot_and_routes(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run-usage", "run-usage")
    intent = RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130")
    store.record_start(
        config={"llm": {"provider": "deepseek_official", "model": "deepseek-v4-pro", "base_url": "https://api.deepseek.com", "api_path": "/chat/completions", "auth_env": "DEEPSEEK_API_KEY"}},
        intent=intent,
        scope=Scope(("192.168.78.130",)),
        tools=[],
        system_prompt="system",
    )
    store.record_turn(
        {
            "step_index": 1,
            "phase": "port_discovery",
            "llm_usage": {"prompt_tokens": 4, "completion_tokens": 6, "total_tokens": 10},
            "llm_budget": {
                "kind": "llm_run_token_budget/1",
                "limit_tokens": 100,
                "consumed_tokens": 10,
                "remaining_tokens": 90,
                "status": "within_budget",
            },
            "llm_route": {
                "label": "primary",
                "provider": "deepseek_official",
                "model": "deepseek-v4-pro",
                "fallback_used": False,
            },
            "pending_actions": [],
        }
    )

    snapshot = store.load_llm_usage_snapshot()
    replay = store.build_replay_summary(limit=5)

    assert snapshot is not None
    assert snapshot["totals"]["total_tokens"] == 10
    assert snapshot["budget"]["status"] == "within_budget"
    assert snapshot["last_route"]["provider"] == "deepseek_official"
    assert replay["llm_usage"]["totals"]["total_tokens"] == 10
    assert replay["llm_usage"]["budget"]["status"] == "within_budget"
    assert replay["llm_usage"]["last_route"]["provider"] == "deepseek_official"


def test_session_store_persists_runtime_recap(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run-recap", "run-recap")
    path = store.write_recap(
        {
            "kind": "structured_session_recap_v1",
            "headline": "safe_recon | service_enumeration | target=192.168.78.130",
            "session": {"turn_count": 2, "checkpoint_count": 3, "resume_ready": True},
        },
        phase="service_enumeration",
        step_index=4,
    )

    loaded = store.load_recap()
    index = store.load_session_index()
    transcript = store.load_transcript()
    summary = store.build_replay_summary(limit=5)

    assert path.name == "recap.json"
    assert loaded is not None
    assert loaded["phase"] == "service_enumeration"
    assert loaded["recap"]["headline"].startswith("safe_recon")
    assert index["recap_path"] == str(path)
    assert index["latest_recap_step_index"] == 4
    assert any(entry["event_type"] == "session_recap" for entry in transcript)
    assert summary["runtime_recap"]["latest"]["recap"]["kind"] == "structured_session_recap_v1"


def test_session_store_build_replay_summary_includes_flow_and_context_budget(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "run-3", "run-3")
    intent = RunIntent(mode="safe_recon", target_input_type="direct_target", target="192.168.78.130")
    store.record_start(
        config={"llm": {"provider": "deepseek_official", "model": "deepseek-v4-pro", "base_url": "https://api.deepseek.com", "api_path": "/chat/completions", "auth_env": "DEEPSEEK_API_KEY"}},
        intent=intent,
        scope=Scope(("192.168.78.130",)),
        tools=[],
        system_prompt="system",
    )
    store.record_event("run_started", {"intent": intent.__dict__})
    store.record_event(
        "context_budget",
        {
            "strategy": "three_layer_five_pass_runtime_compaction",
            "estimated_tokens_before": 1000,
            "estimated_tokens_after": 620,
            "token_budget": 600,
            "trims_applied": ["observation_text_700"],
            "compression_layers": [
                {
                    "layer": "structural_guard",
                    "applied": True,
                    "estimated_tokens_before": 1000,
                    "estimated_tokens_after": 1000,
                    "actions": ["preserve run scope"],
                }
            ],
        },
    )
    store.record_turn(
        {
            "step_index": 1,
            "phase": "port_discovery",
            "messages": {
                "user": {"content": '{"phase_guidance":"scan ports"}'},
                "assistant": {"content": None, "tool_calls": [{"id": "call_1", "function": {"name": "nmap_service_scan", "arguments": '{"target":"192.168.78.130","reason":"scan"}'}}]},
            },
            "tool_calls": [{"id": "call_1", "function": {"name": "nmap_service_scan", "arguments": '{"target":"192.168.78.130","reason":"scan"}'}}],
            "available_tool_ids": ["nmap_service_scan"],
            "pending_actions": ["scan"],
            "last_control_action": "continue",
            "last_control_reason": "need evidence",
        }
    )
    store.record_event(
        "tool_feedback",
        {
            "step_index": 1,
            "phase": "port_discovery",
            "tool_call": {"id": "call_1", "function": {"name": "nmap_service_scan"}},
            "feedback": {
                "tool_id": "nmap_service_scan",
                "status": "success",
                "returncode": 0,
                "summary": "open 80/tcp",
                "failure_category": None,
                "parsed_findings": [{"type": "service", "host": "192.168.78.130", "port": 80, "service": "http", "state": "open"}],
                "artifact_paths": [],
                "command": ["nmap"],
            },
        },
    )
    store.write_checkpoint(
        {
            "event": "tool:nmap_service_scan",
            "phase": "port_discovery",
            "step_index": 1,
            "pending_actions": ["scan"],
            "last_control_action": "continue",
            "last_control_reason": "need evidence",
            "run_state": {"run_id": "run-3", "intent": intent.__dict__},
        }
    )

    summary = store.build_replay_summary(limit=5)

    assert summary["replay_version"] == 1
    assert summary["flow"]["turn_count"] == 1
    assert summary["flow"]["checkpoint_count"] == 1
    assert summary["tool_usage"]["planned"][0]["item"] == "nmap_service_scan"
    assert summary["tool_usage"]["executed"][0]["item"] == "nmap_service_scan"
    assert summary["context_budget"]["latest"]["strategy"] == "three_layer_five_pass_runtime_compaction"
    assert summary["runtime_recap"]["latest"] is None
    assert summary["recent_turns"][0]["attachments"]["tool_feedback"]
