from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402
from netsec_control_plane.app_helpers import (  # noqa: E402
    _mcp_offline_alternative_warnings,
    _stale_skill_reference_warnings,
)
from netsec_control_plane.config_audit import ConfigSnapshotStore  # noqa: E402
from netsec_control_plane.degradation import degradation_strategy_for  # noqa: E402
from netsec_control_plane.hooks import HookRegistry, HookRule, dispatch_hooks, match_hook  # noqa: E402
from netsec_control_plane.notifications import (  # noqa: E402
    NotificationOutbox,
    NotificationRegistry,
    NotificationRule,
    dispatch_notifications,
    ensure_default_notification_rules,
)
from netsec_control_plane.playbooks import summarize_playbook_runs  # noqa: E402
from netsec_control_plane.regression_suite import (  # noqa: E402
    evaluate_regression_case,
    load_regression_suite,
    summarize_regression_runs,
)
from netsec_control_plane.retention import RetentionPolicy, run_retention  # noqa: E402
from netsec_control_plane.schedules import ScheduleRegistry, ScheduleRule, cron_matches, due_schedules  # noqa: E402
from netsec_control_plane.secret_store import SecretStore  # noqa: E402
from netsec_control_plane.worker_registry import WorkerRegistration, WorkerRegistry  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]


def test_g51_degradation_strategy_switches_and_concludes() -> None:
    assert degradation_strategy_for(kind="tool", consecutive_failures=3, has_fallback_route=False)["strategy"] == "switch_tool"
    assert degradation_strategy_for(kind="model", consecutive_failures=3, has_fallback_route=True)["strategy"] == "switch_model"
    assert degradation_strategy_for(kind="model", consecutive_failures=6, has_fallback_route=True)["strategy"] == "conclude"


def test_g52_hooks_match_and_dispatch_with_audit(tmp_path) -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(EngagementCreateRequest(engagement_id="eng-hook", root_domains=("example.test",)))
    registry = HookRegistry(tmp_path / "hooks.json")
    registry.upsert(
        HookRule(
            hook_id="h1",
            event_patterns=("agent_runtime.tool_call_",),
            actions=("notify", "pause"),
        )
    )
    assert match_hook(registry.list()[0], "agent_runtime.tool_call_completed") is True
    event = SimpleNamespace(
        event_id="ev-1",
        event_type="agent_runtime.tool_call_completed",
        engagement_id="eng-hook",
    )
    results = dispatch_hooks(registry, store, "eng-hook", event)
    assert results[0]["actions"] == ["notify", "pause"]
    types = [item.event_type for item in store.list_events("eng-hook")]
    assert "hook.dispatched" in types


def test_g53_cron_matches_and_due_schedules(tmp_path) -> None:
    moment = datetime(2026, 8, 12, 3, 30, tzinfo=timezone.utc)
    assert cron_matches("30 3 * * *", moment) is True
    assert cron_matches("0 3 * * *", moment) is False
    assert cron_matches("*/15 * * * *", moment.replace(minute=30)) is True
    registry = ScheduleRegistry(tmp_path / "schedules.json")
    registry.upsert(
        ScheduleRule(
            schedule_id="s1",
            cron="30 3 * * *",
            action="rescan",
            engagement_id="",
            payload={},
        )
    )
    assert due_schedules(registry, moment)[0].schedule_id == "s1"
    assert due_schedules(registry, moment.replace(hour=4)) == ()


def test_g54_worker_registry_heartbeat_leader_and_suggestion() -> None:
    registry = WorkerRegistry(heartbeat_ttl_seconds=60)
    registry.register(
        WorkerRegistration(worker_id="w1", host="h1", roles=("host_pentest",), heartbeat_at=time.monotonic())
    )
    registry.register(
        WorkerRegistration(worker_id="w2", host="h2", roles=("web_asset_intelligence",), heartbeat_at=time.monotonic())
    )
    assert len(registry.healthy()) == 2
    assert registry.leader().worker_id == "w1"
    assert registry.suggested_worker("host_pentest").worker_id == "w1"
    assert registry.heartbeat("w1") is not None


def test_g55_playbook_defaults_and_run_via_api(tmp_path) -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-playbook"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    playbooks = client.get("/playbooks").json()["playbooks"]
    assert any(item["playbook_id"] == "web-login-validation" for item in playbooks)
    run = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "seed",
            "objective": "seed task",
            "priority": 1,
            "actor_id": "operator",
        },
    )
    assert run.status_code == 200
    response = client.post(
        "/playbooks/web-login-validation:run",
        json={"engagement_id": engagement_id, "context": {"url": "http://127.0.0.1:8080/app"}, "actor_id": "operator"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["step_count"] == 3
    assert len(payload["created_tasks"]) == 3


def test_g56_regression_suite_loads_and_summarizes() -> None:
    cases = load_regression_suite(ROOT / "tests" / "fixtures" / "regression-suite.yaml")
    assert any(case.case_id == "web-sqli-login" for case in cases)
    events = (
        SimpleNamespace(event_type="regression.run_started", payload={"case_id": "web-sqli-login"}),
        SimpleNamespace(
            event_type="regression.case_completed",
            payload={"case_id": "web-sqli-login", "cost_usd": 0.4},
        ),
        SimpleNamespace(
            event_type="regression.case_failed",
            payload={"case_id": "cms-user-enum"},
        ),
    )
    summary = summarize_regression_runs(events)
    # Read by case id: the rows come back sorted, and this test is about which case
    # passed, not about where its id happens to fall in the alphabet.
    by_case = {row["case_id"]: row for row in summary["runs"]}
    assert by_case["web-sqli-login"]["success_rate"] == 1.0
    assert by_case["cms-user-enum"]["success_rate"] == 0.0


def test_g57_notification_rules_dedupe_and_audit(tmp_path) -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(EngagementCreateRequest(engagement_id="eng-notify", root_domains=("example.test",)))
    registry = NotificationRegistry(tmp_path / "notifications.json")
    registry.upsert(
        NotificationRule(
            rule_id="n1",
            event_types=("agent_runtime.worker_reported",),
            channel="desktop",
        )
    )
    outbox = NotificationOutbox(tmp_path / "outbox.jsonl")
    event = SimpleNamespace(event_id="ev-1", event_type="agent_runtime.worker_reported")
    first = dispatch_notifications(registry, outbox, store, "eng-notify", event)
    second = dispatch_notifications(registry, outbox, store, "eng-notify", event)
    assert len(first) == 1
    assert second == ()
    assert len(outbox.list()) == 1
    types = [item.event_type for item in store.list_events("eng-notify")]
    assert "notification.dispatched" in types


def test_g66_secret_store_encrypts_rotates_and_audits(tmp_path) -> None:
    store = SecretStore(tmp_path / "secrets")
    store.set_secret("DEEPSEEK_API_KEY", "sk-abc")
    assert store.get_secret("DEEPSEEK_API_KEY") == "sk-abc"
    raw = (tmp_path / "secrets" / "encrypted.json").read_text(encoding="utf-8")
    assert "sk-abc" not in raw
    result = store.rotate()
    assert result["rotated"] is True
    assert store.get_secret("DEEPSEEK_API_KEY") == "sk-abc"
    assert store.delete("DEEPSEEK_API_KEY") is True
    assert "DEEPSEEK_API_KEY" not in store.list_names()


def test_g66_secret_store_migrates_legacy_dotenv(tmp_path) -> None:
    from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults

    store = SecretStore(tmp_path / "secrets")
    env_path = tmp_path / "model-provider.env"
    env_path.write_text("DEEPSEEK_API_KEY=sk-legacy\n", encoding="utf-8")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config.json",
        secret_path=env_path,
        secret_store=store,
    )
    env = model_store.secret_environment()
    assert env.get("DEEPSEEK_API_KEY") == "sk-legacy"
    assert store.get_secret("DEEPSEEK_API_KEY") == "sk-legacy"


def test_g69_retention_deletes_expired_artifacts_and_audits(tmp_path) -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(EngagementCreateRequest(engagement_id="eng-ret", root_domains=("example.test",)))
    artifact_dir = tmp_path / "artifacts" / "runs" / "run-1" / "evidence"
    artifact_dir.mkdir(parents=True)
    old_file = artifact_dir / "old.txt"
    old_file.write_text("old", encoding="utf-8")
    old_time = time.time() - 40 * 86400
    os.utime(old_file, (old_time, old_time))
    fresh_file = artifact_dir / "fresh.txt"
    fresh_file.write_text("fresh", encoding="utf-8")
    audit_path = tmp_path / "audit.jsonl"
    result = run_retention(
        tmp_path,
        store,
        "eng-ret",
        policy=RetentionPolicy(artifacts_ttl_days=30, backups_ttl_days=14, dry_run=False),
        audit=lambda event_type, payload: audit_path.write_text(
            json.dumps({"event_type": event_type, "payload": payload}),
            encoding="utf-8",
        ),
    )
    assert result["removed_count"] == 1
    assert not old_file.exists()
    assert fresh_file.exists()
    assert "retention.cleaned" in audit_path.read_text(encoding="utf-8")


def test_g70_auth_required_with_token_and_origin(tmp_path, monkeypatch) -> None:
    store = InMemoryControlPlaneStore()
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    client = TestClient(
        create_app(
            store=store,
            settings=ServerSettings(host="127.0.0.1", port=8000, auth_enabled=True),
        )
    )
    # /auth/status is public metadata: it reports the enabled state without
    # requiring a token; protected endpoints still reject anonymous callers.
    no_token_status = client.get("/auth/status")
    assert no_token_status.status_code == 200
    assert no_token_status.json()["auth_enabled"] is True
    assert no_token_status.json()["current_user"] is None
    assert client.get("/secrets").status_code == 401
    login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    assert login.status_code == 200, login.text
    token = login.json()["tokens"]["access_token"]
    with_token = client.get("/auth/status", headers={"Authorization": f"Bearer {token}"})
    assert with_token.status_code == 200
    body = with_token.json()
    assert body["auth_enabled"] is True
    assert body["current_user"]["username"] == "admin"
    assert client.get("/secrets", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_g70_non_loopback_bind_fails_closed_without_token(monkeypatch) -> None:
    from netsec_control_plane.server import ServerSettings

    monkeypatch.delenv("NETSEC_AUTH_TOKEN", raising=False)
    client = TestClient(
        create_app(settings=ServerSettings(host="0.0.0.0", port=8000, auth_enabled=True))
    )
    response = client.get("/auth/status")
    assert response.status_code == 503
    assert "authentication_required_but_token_missing" in response.json()["detail"]


def test_g71_config_snapshot_audit_and_rollback(tmp_path) -> None:
    store = ConfigSnapshotStore(tmp_path / "snapshots")
    config = tmp_path / "config.yaml"
    config.write_text("original\n", encoding="utf-8")
    snapshot = store.snapshot(config)
    config.write_text("changed\n", encoding="utf-8")
    store.rollback(snapshot["snapshot_id"])
    assert config.read_text(encoding="utf-8") == "original\n"
    assert store.list()[0]["sha256"] == snapshot["sha256"]


def test_phase_i_api_smoke(tmp_path) -> None:
    client = TestClient(create_app())
    assert client.get("/hooks").status_code == 200
    hook = client.put("/hooks/h-test", json={"event_patterns": ["agent_runtime."], "actions": ["notify"]})
    assert hook.status_code == 200
    assert client.get("/hooks").json()["hooks"][0]["hook_id"] == "h-test"
    schedule = client.put("/schedules/s-test", json={"cron": "0 3 * * 0", "action": "rescan"})
    assert schedule.status_code == 200
    assert client.post("/schedules:check").status_code == 200
    worker = client.post("/workers:register", json={"worker_id": "w1", "host": "h1"})
    assert worker.status_code == 200
    assert client.get("/workers:leader").json()["leader"]["worker_id"] == "w1"
    secret = client.put("/secrets/TEST_KEY", json={"value": "v1"})
    assert secret.status_code == 200
    assert "TEST_KEY" in client.get("/secrets").json()["secrets"]
    assert client.post("/secrets:rotate").status_code == 200
    assert client.post("/retention:run?dry_run=true").status_code == 200
    assert client.get("/config/audit").status_code == 200
    assert client.get("/regression").status_code == 200
    assert client.get("/regression/runs").status_code == 200
    assert client.get("/auth/status").status_code == 200


def test_g55_playbook_runs_success_rate() -> None:
    events = (
        SimpleNamespace(
            event_type="playbook.run_started",
            payload={"playbook_id": "p1", "playbook_name": "P1", "version": "1.0"},
        ),
        SimpleNamespace(
            event_type="agent_runtime.worker_reported",
            payload={
                "status": "completed",
                "metadata": {"playbook_id": "p1", "playbook_step_index": 0},
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.worker_reported",
            payload={
                "status": "failed",
                "metadata": {"playbook_id": "p1", "playbook_step_index": 1},
            },
        ),
    )
    summary = summarize_playbook_runs(events)
    row = summary["runs"][0]
    assert row["run_count"] == 1
    assert row["completed"] == 1
    assert row["failed"] == 1
    assert row["success_rate"] == 0.5


def test_g56_regression_does_not_pass_on_prose_alone() -> None:
    """F45: the evaluation used to pass whenever a summary contained the word."""

    case = load_regression_suite(ROOT / "tests" / "fixtures" / "regression-suite.yaml")[0]
    events = (
        SimpleNamespace(
            event_type="agent_runtime.tool_call_completed",
            payload={"tool_id": "sqlmap_safe_probe", "summary": "sql injection confirmed in login", "duration_ms": 100},
        ),
        SimpleNamespace(
            event_type="agent_runtime.tool_call_completed",
            payload={"tool_id": "http_replay_workflow", "summary": "authentication bypass verified", "duration_ms": 80},
        ),
        SimpleNamespace(
            event_type="agent_runtime.model_call_completed",
            payload={
                "provider": "ollama",
                "model": "local",
                "usage": {"prompt_tokens": 1000, "completion_tokens": 500},
            },
        ),
    )
    result = evaluate_regression_case(events, case)
    # The prose mentioned both expected classes; the ledger holds nothing.
    assert result["text_mentions"] == ["authentication_bypass", "sql_injection"]
    assert result["passed"] is False
    assert result["found"] == []
    assert result["verdict_source"] == "judgement_ledger"
    assert result["within_budget"] is True


def test_g56_regression_reads_cost_from_the_envelope_a_real_run_writes() -> None:
    """F47: the durable rows wrap the payload, so the budgets never bit."""

    case = load_regression_suite(ROOT / "tests" / "fixtures" / "regression-suite.yaml")[1]
    events = (
        SimpleNamespace(
            event_type="agent_runtime.model_call_completed",
            payload={
                "schema_version": "netsec.agent_tool_call_event/1",
                "payload": {
                    "provider": "deepseek_official",
                    "model": "deepseek-flash",
                    "usage": {
                        "prompt_tokens": 17080,
                        "completion_tokens": 694,
                        "cached_prompt_tokens": 13568,
                    },
                },
            },
        ),
    )
    result = evaluate_regression_case(events, case)
    assert result["total_tokens"] == 17774
    assert result["cost_usd"] > 0


def test_g56_regression_passes_on_an_accepted_target_bound_finding() -> None:
    case = load_regression_suite(ROOT / "tests" / "fixtures" / "regression-suite.yaml")[0]
    # The fixture case expects two classes; both have to be accepted findings with
    # their own target-bound evidence for the case to pass.
    verdicts = [
        {
            "channel": "http://lab.test/login.php#sqli",
            "verdict": "confirmed",
            "class": "sql_injection",
            "evidence_ref": "ev_tool_lab_sqli",
            # F91: the accepted verdict names the shape it rests on (the judge's
            # contract asks for it; the ledger applies the class standard to it).
            "evidence_shape": "differential",
        },
        {
            "channel": "http://lab.test/login.php#auth",
            "verdict": "confirmed",
            "class": "authentication_bypass",
            "evidence_ref": "ev_tool_lab_auth",
            "evidence_shape": "cross_identity",
        },
    ]
    judgements = [
        {
            "evidence_id": "ev_tool_lab_sqli",
            "level": "l3_candidate",
            "status": "accepted",
            # F91: an accepted verdict names the shape it rests on.
            "evidence_shape": "differential",
            "reason": "target-bound 200 with a boolean differential; the baseline differs",
        },
        {
            "evidence_id": "ev_tool_lab_auth",
            "level": "l3_candidate",
            "status": "accepted",
            "evidence_shape": "cross_identity",
            "reason": "session-bound request without credentials reaches the console",
        },
    ]
    events = (
        SimpleNamespace(
            event_type="agent_runtime.tool_loop_turn_recorded",
            payload={
                "task_id": "task-judge",
                "status": "completed",
                "summary": "Host Evidence Judge reviewed the proof refs",
                "metadata": {"target_phase": "verify"},
                "channel_verdicts": verdicts,
                "evidence_judgements": judgements,
                # The target identity comes from recorded facts: the evidence the
                # judge cites carries the binding (F36②), not the judge's prose.
                "tool_result_envelopes": [
                    {
                        "envelope_id": "toolenv-lab-1",
                        "evidence_refs": [
                            {
                                "evidence_id": "ev_tool_lab_sqli",
                                "target_binding": {"url": "http://lab.test/login.php"},
                            },
                            {
                                "evidence_id": "ev_tool_lab_auth",
                                "target_binding": {"url": "http://lab.test/login.php"},
                            },
                        ],
                    }
                ],
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.model_call_completed",
            payload={
                "provider": "ollama",
                "model": "local",
                "usage": {"prompt_tokens": 1000, "completion_tokens": 500},
            },
        ),
    )
    result = evaluate_regression_case(events, case)
    assert result["passed"] is True, result
    assert result["found"] == ["authentication_bypass", "sql_injection"]
    assert result["ledger_accepted_finding_claim_count"] == 2
    assert result["accepted_without_target"] == []
    assert result["within_budget"] is True


def test_g57_default_notification_rules_seeded(tmp_path) -> None:
    registry = NotificationRegistry(tmp_path / "notifications.json")
    rules = ensure_default_notification_rules(registry)
    assert {rule.rule_id for rule in rules} == {"gate-waiting", "task-failed", "budget-exceeded"}


def test_g70_viewer_role_is_read_only(tmp_path, monkeypatch) -> None:
    store = InMemoryControlPlaneStore()
    monkeypatch.setenv("NETSEC_REQUIRE_AUTH", "1")
    monkeypatch.setenv("NETSEC_AUTH_TOKEN", "secret-token")
    monkeypatch.setenv("NETSEC_AUTH_ROLE", "viewer")
    client = TestClient(create_app(store=store))
    assert client.get("/auth/status", headers={"Authorization": "Bearer secret-token"}).status_code == 200
    denied = client.post("/schedules:check", headers={"Authorization": "Bearer secret-token"})
    assert denied.status_code == 403


def test_g71_config_snapshot_written_on_runtime_config_update(tmp_path) -> None:
    client = TestClient(create_app())
    before = client.get("/config/audit").json()["snapshots"]
    response = client.put(
        "/runtime-config",
        json={
            "database": {
                "backend": "sqlite",
                "sqlite_path": "runtime/state/netsec-control-plane.sqlite3",
                "host": "127.0.0.1",
                "port": 5432,
                "database": "netsec",
                "username": "netsec",
                "password_env": "NETSEC_DATABASE_PASSWORD",
                "sslmode": "prefer",
            },
            "embedding": {"provider": "disabled", "model": "bge-m3", "base_url": "http://127.0.0.1:11434"},
        },
    )
    assert response.status_code == 200
    after = client.get("/config/audit").json()["snapshots"]
    # /config/audit is a newest-first bounded window (200 rows). Once the
    # history is full, writing one snapshot evicts one old row, so total length
    # is not evidence that the mutation was audited. Require a new snapshot
    # identity at the head while preserving the bounded read contract.
    before_ids = {snapshot["snapshot_id"] for snapshot in before}
    after_ids = {snapshot["snapshot_id"] for snapshot in after}
    new_snapshot_ids = after_ids - before_ids
    assert new_snapshot_ids
    assert after[0]["snapshot_id"] in new_snapshot_ids
    assert len(after) <= 200


def test_g31_stale_skill_reference_warning() -> None:
    class FakeRegistry:
        def get_skill(self, name, allow_full_library=False):
            if name == "demo":
                return SimpleNamespace(name="demo", version="2.0")
            raise FileNotFoundError(name)

    warnings = _stale_skill_reference_warnings(("demo@1.0", "missing@1.0"), FakeRegistry())
    assert any("1.0" in warning and "2.0" in warning for warning in warnings)


def test_g35_mcp_offline_alternative_warning() -> None:
    event = SimpleNamespace(
        event_type="external_mcp.tool_call_failed",
        payload={"failure_category": "external_mcp_server_offline"},
    )
    warnings = _mcp_offline_alternative_warnings((event,))
    assert warnings and "offline" in warnings[0].lower()


def test_g49_analytics_model_day_and_cache_breakdown() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-analytics-breakdown"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    for index in range(2):
        client.post(
            f"/engagements/{engagement_id}/agent-runtime/tasks",
            json={
                "agent_role": "web_asset_intelligence",
                "worker_kind": "web_surface",
                "title": f"task-{index}",
                "objective": "analytics",
                "priority": 1,
                "actor_id": "operator",
            },
        )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.model_call_completed",
        actor="agent_worker",
        payload={
            "provider": "deepseek_official",
            "model": "deepseek-v4-flash",
            "worker_kind": "web_surface",
            "duration_ms": 100,
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 50,
                "total_tokens": 150,
                "cached_prompt_tokens": 40,
                "uncached_prompt_tokens": 60,
            },
        },
    )
    payload = client.get(f"/engagements/{engagement_id}/analytics").json()
    llm = payload["llm_usage"]
    assert llm["cached_prompt_tokens"] == 40
    assert llm["uncached_prompt_tokens"] == 60
    assert llm["cache_hit_rate"] == 0.4
    assert llm["by_model"][0]["model"] == "deepseek-v4-flash"
    assert llm["by_model"][0]["total_tokens"] == 150
    assert llm["by_day"] and llm["by_day"][0]["total_tokens"] == 150
    assert llm["by_hour"] and llm["by_hour"][0]["total_tokens"] == 150
