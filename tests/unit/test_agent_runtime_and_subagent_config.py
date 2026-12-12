from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.agent_runtime_config import (  # noqa: E402
    AgentRuntimeConfigUpdate,
    LocalAgentRuntimeConfigStore,
)
import netsec_legacy_v2_runtime.agent_worker_daemon as agent_worker_daemon  # noqa: E402
from netsec_control_plane.agent_runtime import _fork_session_id  # noqa: E402
from netsec_control_plane.subagent_profile_config import (  # noqa: E402
    LocalSubagentProfileConfigStore,
    SubagentProfileUpdate,
    effective_subagent_profiles,
    merge_profile_override,
)
from netsec_control_plane.subagent_profiles import (  # noqa: E402
    SubagentProfile,
)


def test_repeated_forks_keep_conversation_identity_bounded_and_unique() -> None:
    source = (
        "session.eng_accept_20261103_r35_dvwa_agent.host_pentest."
        "host_asset_url_bafd3a744caf88caff06_handoff_5f472b626778b52e:"
        "fork:88caff0.3ac2415e:fork:e3a0581.0e88ab95"
    )

    first = _fork_session_id(
        source,
        engagement_id="eng_accept_20261103_r35_dvwa_agent",
        role="host_pentest",
        host_run_id="host_run_fork_dcc544d0671c4a2cc0ed6610",
        branch_id="branch.fork.host_pentest.host_pentest.33c1078df1.07bb2e5f",
    )
    second = _fork_session_id(
        first,
        engagement_id="eng_accept_20261103_r35_dvwa_agent",
        role="host_pentest",
        host_run_id="host_run_fork_3b6b889d24feb6308d283f96",
        branch_id="branch.fork.host_pentest.host_pentest.6ab6b04034.abcdef12",
    )

    assert first != second
    assert len(first) <= 180
    assert len(second) <= 180
    assert first.rsplit(":fork:", 1)[-1] == "1078df1.07bb2e5f"
    assert second.rsplit(":fork:", 1)[-1] == "6b04034.abcdef12"


def test_agent_runtime_config_defaults_and_persistence(tmp_path: Path) -> None:
    store = LocalAgentRuntimeConfigStore(tmp_path / "agent-runtime.json")

    document = store.get_document()
    assert document.max_parallel_tasks_per_engagement == 4
    assert document.max_tasks_per_engagement == 4
    assert document.enable_knowledge_default is True
    assert document.max_knowledge_hits == 6
    assert document.max_forced_skills == 3

    result = store.update(
        AgentRuntimeConfigUpdate(
            max_parallel_tasks_per_engagement=2,
            max_tasks_per_engagement=8,
            enable_knowledge_default=False,
            max_knowledge_hits=3,
            max_forced_skills=2,
            actor_id="test",
        )
    )
    assert result.saved.max_parallel_tasks_per_engagement == 2
    assert result.saved.max_tasks_per_engagement == 8
    assert result.saved.enable_knowledge_default is False
    assert result.saved.max_knowledge_hits == 3
    assert result.saved.max_forced_skills == 2
    assert "max_parallel_tasks_per_engagement" in result.changed_fields
    assert "enable_knowledge_default" in result.changed_fields
    assert "max_knowledge_hits" in result.changed_fields
    assert "max_forced_skills" in result.changed_fields

    limits = store.effective_limits(
        fallback_max_tasks=4,
        fallback_max_parallel=4,
        fallback_max_turns=16,
        fallback_max_total_turns=120,
    )
    assert limits == (8, 2, 16, 360)

    reloaded = LocalAgentRuntimeConfigStore(tmp_path / "agent-runtime.json").get_document()
    assert reloaded.max_parallel_tasks_per_engagement == 2
    assert reloaded.enable_knowledge_default is False
    assert reloaded.max_knowledge_hits == 3
    assert reloaded.max_forced_skills == 2


def test_agent_worker_daemon_uses_replay_config_for_demo_engagement(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    captured: dict[str, object] = {}

    def fake_runner(config: object, *, client: object = None, sleeper: object = None, stop_requested: object = None) -> object:
        captured["config"] = config
        return SimpleNamespace(claimed_count=0, completed_count=0, failed_count=0, tasks=())

    monkeypatch.setattr(agent_worker_daemon, "run_agent_worker_runner", fake_runner)
    daemon = agent_worker_daemon.AgentWorkerDaemon(
        agent_worker_daemon.AgentWorkerDaemonConfig(
            control_plane_url="http://127.0.0.1:8000",
            execute_tools=True,
        )
    )

    daemon._run_single_worker(
        client=object(),
        engagement_id="eng-demo-1",
        runner_index=0,
        max_tasks=1,
        max_parallel=1,
        max_turns=16,
        max_total_turns=120,
        demo_mode=True,
    )
    demo_config = captured["config"]
    assert demo_config.dry_run_llm is True
    assert demo_config.execute_tools is False
    assert demo_config.allow_model_dry_run_fallback is True
    assert demo_config.recorded_llm_path.endswith("demo-full-flow.json")
    assert demo_config.recorded_llm_strict is False

    daemon._run_single_worker(
        client=object(),
        engagement_id="eng-real-1",
        runner_index=0,
        max_tasks=1,
        max_parallel=1,
        max_turns=16,
        max_total_turns=120,
        demo_mode=False,
    )
    real_config = captured["config"]
    assert real_config.dry_run_llm is False
    assert real_config.execute_tools is True
    assert real_config.recorded_llm_path == ""


def test_subagent_profile_override_merge_and_effective_list(tmp_path: Path) -> None:
    default = SubagentProfile(
        profile_id="subdomain_recon",
        name="Subdomain Recon Specialist",
        description="d",
        agent_role="web_asset_intelligence",
        worker_kind="passive_recon",
        required_tools=("subfinder", "amass_passive"),
        max_tool_calls=8,
        objective_template="default objective",
        phases=("subagent", "asset_discovery"),
    )
    store = LocalSubagentProfileConfigStore(tmp_path / "subagent-profiles.json")

    assert merge_profile_override(default, None).enabled is True
    assert merge_profile_override(default, None).overridden == ()

    store.update(
        "subdomain_recon",
        SubagentProfileUpdate(
            enabled=False,
            max_tool_calls=3,
            required_tools=("subfinder",),
            actor_id="test",
        ),
    )
    effective = effective_subagent_profiles((default,), store)
    assert len(effective) == 1
    assert effective[0].enabled is False
    assert effective[0].max_tool_calls == 3
    assert effective[0].required_tools == ("subfinder",)
    assert set(effective[0].overridden) == {"enabled", "max_tool_calls", "required_tools"}

    store.reset("subdomain_recon")
    effective_after_reset = effective_subagent_profiles((default,), store)
    assert effective_after_reset[0].enabled is True
    assert effective_after_reset[0].max_tool_calls == 8
    assert effective_after_reset[0].overridden == ()


def test_subagent_profile_override_persists_across_instances(tmp_path: Path) -> None:
    default = SubagentProfile(
        profile_id="xss_validator",
        name="XSS Channel Validator",
        description="d",
        agent_role="web_asset_intelligence",
        worker_kind="safe_validation",
        required_tools=("browser_verify",),
        max_tool_calls=8,
        objective_template="default",
        phases=("subagent", "validation"),
    )
    path = tmp_path / "subagent-profiles.json"
    LocalSubagentProfileConfigStore(path).update(
        "xss_validator",
        SubagentProfileUpdate(enabled=False, actor_id="test"),
    )

    override = LocalSubagentProfileConfigStore(path).override_for("xss_validator")
    assert override is not None
    assert override.enabled is False

    merged = merge_profile_override(default, override)
    assert merged.enabled is False
    assert merged.profile_id == "xss_validator"


def test_unknown_override_fields_are_ignored_safely(tmp_path: Path) -> None:
    store = LocalSubagentProfileConfigStore(tmp_path / "subagent-profiles.json")
    empty = store.override_for("missing")
    assert empty is None
    assert store.reset("missing") is None
    assert store.get_document().profiles == {}


def test_effective_subagent_profile_keeps_defaults_for_unoverridden_fields(tmp_path: Path) -> None:
    default = SubagentProfile(
        profile_id="knowledge_deep_dive",
        name="Knowledge Deep-Dive Specialist",
        description="d",
        skills=("knowledge",),
        agent_role="knowledge",
        worker_kind="knowledge_retriever",
        required_tools=("knowledge_search",),
        max_tool_calls=6,
        objective_template="default objective",
        phases=("subagent", "knowledge"),
    )
    store = LocalSubagentProfileConfigStore(tmp_path / "subagent-profiles.json")
    store.update(
        "knowledge_deep_dive",
        SubagentProfileUpdate(objective_template="custom objective", actor_id="test"),
    )
    effective = effective_subagent_profiles((default,), store)[0]
    assert effective.objective_template == "custom objective"
    assert effective.required_tools == ("knowledge_search",)
    assert effective.skills == ("knowledge",)
    assert effective.max_tool_calls == 6


def _context_window_for(role_profile: object):
    from netsec_control_plane.agent_runtime import build_agent_runtime_context_window

    return build_agent_runtime_context_window(
        engagement_id="eng_context_window_test",
        agent_role="evidence_judge",
        current_phase="stage1",
        assets=(),
        assessment=None,
        host_runs=(),
        events=(),
        role_profile=role_profile,
        latest_context=None,
    )


def test_runtime_context_window_reports_the_role_ceiling_not_the_fallback() -> None:
    """The snapshot used to report 32000 for every role.

    ``build_agent_runtime_context_window`` read the role profile with
    ``_dict()``, which returns ``{}`` for the role *status object* the
    supervisor path passes in.  The window therefore fell back to the
    historical 32000 default while the same API response's ``budget`` block
    showed the real effective value, and the overflow ratio was computed
    against the wrong denominator.
    """

    from netsec_control_plane.model_config import (
        ModelProviderDefaults,
        default_role_profile,
        resolve_role_model_provider_status,
    )

    status = resolve_role_model_provider_status(
        ModelProviderDefaults(
            provider="deepseek_official",
            backend="litellm",
            model="deepseek-v4-flash",
            base_url="https://api.deepseek.com",
            auth_env="DEEPSEEK_API_KEY",
        ),
        default_role_profile("evidence_judge"),
        environ={"DEEPSEEK_API_KEY": "secret"},
    )

    from_object = _context_window_for(status)
    assert from_object.max_context_tokens == status.max_context_tokens == 65536

    # The mapping form the per-task path passes must keep working.
    from_mapping = _context_window_for({"max_context_tokens": 49152})
    assert from_mapping.max_context_tokens == 49152


def test_session_context_window_is_scoped_to_the_role_ceiling() -> None:
    """Sessions used to share one ceiling (the supervisor's, or the 32000 default).

    ``_sessions_from_tasks`` hands the same window object to every session, so
    the numbers a role reported were not the numbers it ran with.  Re-scoping
    must change only the ceiling and the derived overflow state.
    """

    from netsec_control_plane.agent_runtime import (
        AgentRuntimeContextWindow,
        context_overflow_state,
        role_scoped_context_window,
    )

    shared = AgentRuntimeContextWindow(
        strategy="pinned_hot_retrieved_deferred_window",
        max_context_tokens=117964,
        retained_tokens=100_000,
        overflow_state=context_overflow_state(
            retained_tokens=100_000, max_context_tokens=117964
        ),
    )
    assert shared.overflow_state == "compress"  # 100k / 117,964 = 0.85

    evidence_judge = role_scoped_context_window(shared, {"max_context_tokens": 65536})
    assert evidence_judge.max_context_tokens == 65536
    assert evidence_judge.overflow_state == "blocked"  # 100k / 65,536 > 1
    assert evidence_judge.retained_tokens == shared.retained_tokens
    assert shared.max_context_tokens == 117964  # the shared window is untouched

    from netsec_control_plane.model_config import (
        ModelProviderDefaults,
        default_role_profile,
        resolve_role_model_provider_status,
    )

    status = resolve_role_model_provider_status(
        ModelProviderDefaults(
            provider="deepseek_official",
            backend="litellm",
            model="deepseek-v4-flash",
            base_url="https://api.deepseek.com",
            auth_env="DEEPSEEK_API_KEY",
        ),
        default_role_profile("knowledge"),
        environ={"DEEPSEEK_API_KEY": "secret"},
    )
    # A role *status object* (attribute access) must work as well as a mapping.
    assert role_scoped_context_window(shared, status).max_context_tokens == 65536
    # A role whose ceiling already matches keeps the identical object.
    assert role_scoped_context_window(shared, {"max_context_tokens": 117964}) is shared
