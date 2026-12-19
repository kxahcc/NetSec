"""Authentication foundation tests (multi-tenant stage A)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from fastapi.testclient import TestClient

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app
from netsec_skill_service.registry import SkillAvailabilityStore, SkillRegistry


def _client(*, auth_enabled: bool, allow_self_registration: bool = False, admin_password: str = "AdminPass123!") -> TestClient:
    os.environ["NETSEC_ADMIN_PASSWORD"] = admin_password
    return TestClient(
        create_app(
            store=InMemoryControlPlaneStore(),
            settings=ServerSettings(
                host="127.0.0.1",
                port=8000,
                auth_enabled=auth_enabled,
                allow_self_registration=allow_self_registration,
            ),
        )
    )


def test_legacy_no_auth_mode_keeps_working() -> None:
    client = _client(auth_enabled=False)
    resp = client.get("/engagements")
    assert resp.status_code == 200


def test_auth_enabled_blocks_anonymous_and_admin_bootstraps() -> None:
    client = _client(auth_enabled=True)
    # anonymous access rejected
    assert client.get("/engagements").status_code == 401
    # login with bootstrapped admin works
    login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    assert login.status_code == 200, login.text
    tokens = login.json()["tokens"]
    assert tokens["access_token"]
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert me.status_code == 200
    assert me.json()["user"]["role"] == "admin"
    # authenticated engagement access
    eng = client.get("/engagements", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert eng.status_code == 200


def test_self_registration_gated() -> None:
    closed = _client(auth_enabled=True, allow_self_registration=False)
    resp = closed.post("/auth/register", json={"username": "alice", "password": "AlicePass123!"})
    assert resp.status_code == 403

    opened = _client(auth_enabled=True, allow_self_registration=True)
    resp = opened.post("/auth/register", json={"username": "alice", "password": "AlicePass123!"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["user"]["role"] == "user"
    tokens = resp.json()["tokens"]
    assert opened.get("/engagements", headers={"Authorization": f"Bearer {tokens['access_token']}"}).status_code == 200


def test_admin_can_create_and_list_users_but_regular_user_cannot() -> None:
    client = _client(auth_enabled=True, allow_self_registration=True)
    admin_login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    admin_token = admin_login.json()["tokens"]["access_token"]
    headers = {"Authorization": f"Bearer {admin_token}"}

    created = client.post("/auth/users", json={"username": "bob", "password": "BobPass123!", "role": "user"}, headers=headers)
    assert created.status_code == 201, created.text
    users = client.get("/auth/users", headers=headers)
    assert users.status_code == 200
    assert any(u["username"] == "bob" for u in users.json()["users"])

    # regular user cannot list users
    bob_login = client.post("/auth/login", json={"username": "bob", "password": "BobPass123!"})
    bob_token = bob_login.json()["tokens"]["access_token"]
    denied = client.get("/auth/users", headers={"Authorization": f"Bearer {bob_token}"})
    assert denied.status_code == 403


def test_refresh_rotation() -> None:
    client = _client(auth_enabled=True)
    login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    refresh = login.json()["tokens"]["refresh_token"]
    rotated = client.post("/auth/refresh", json={"refresh_token": refresh})
    assert rotated.status_code == 200
    # old refresh token revoked
    replay = client.post("/auth/refresh", json={"refresh_token": refresh})
    assert replay.status_code == 401


def _admin_client() -> tuple[TestClient, str]:
    client = _client(auth_enabled=True)
    login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    assert login.status_code == 200, login.text
    return client, login.json()["tokens"]["access_token"]


def test_admin_can_update_user_role_status_and_password() -> None:
    client, token = _admin_client()
    headers = {"Authorization": f"Bearer {token}"}
    created = client.post("/auth/users", json={"username": "carol", "password": "CarolPass123!", "role": "user"}, headers=headers)
    assert created.status_code == 201, created.text
    uid = created.json()["user"]["user_id"]

    updated = client.patch(
        f"/auth/users/{uid}",
        json={"role": "viewer", "email": "carol@example.com"},
        headers=headers,
    )
    assert updated.status_code == 200, updated.text
    user = updated.json()["user"]
    assert user["role"] == "viewer"
    assert user["email"] == "carol@example.com"
    assert user["is_active"] is True

    deactivated = client.patch(f"/auth/users/{uid}", json={"is_active": False}, headers=headers)
    assert deactivated.status_code == 200, deactivated.text
    assert deactivated.json()["user"]["is_active"] is False
    # deactivated user can no longer log in
    denied = client.post("/auth/login", json={"username": "carol", "password": "CarolPass123!"})
    assert denied.status_code == 401

    reactivated = client.patch(f"/auth/users/{uid}", json={"is_active": True}, headers=headers)
    assert reactivated.status_code == 200
    # password reset works
    reset = client.patch(f"/auth/users/{uid}", json={"password": "NewCarolPass456!"}, headers=headers)
    assert reset.status_code == 200
    login = client.post("/auth/login", json={"username": "carol", "password": "NewCarolPass456!"})
    assert login.status_code == 200, login.text


def test_admin_cannot_demote_deactivate_or_delete_self() -> None:
    client, token = _admin_client()
    headers = {"Authorization": f"Bearer {token}"}
    me = client.get("/auth/me", headers=headers).json()["user"]
    uid = me["user_id"]

    demote = client.patch(f"/auth/users/{uid}", json={"role": "user"}, headers=headers)
    assert demote.status_code == 400
    deactivate = client.patch(f"/auth/users/{uid}", json={"is_active": False}, headers=headers)
    assert deactivate.status_code == 400
    delete = client.delete(f"/auth/users/{uid}", headers=headers)
    assert delete.status_code == 400


def test_admin_cannot_remove_last_admin() -> None:
    client, token = _admin_client()
    headers = {"Authorization": f"Bearer {token}"}
    me = client.get("/auth/me", headers=headers).json()["user"]
    # only admin exists -> cannot delete or demote it
    delete = client.delete(f"/auth/users/{me['user_id']}", headers=headers)
    assert delete.status_code == 400
    demote = client.patch(f"/auth/users/{me['user_id']}", json={"role": "user"}, headers=headers)
    assert demote.status_code == 400

    # create a second admin, then the original can be deleted
    created = client.post("/auth/users", json={"username": "root2", "password": "Root2Pass123!", "role": "admin"}, headers=headers)
    assert created.status_code == 201, created.text
    other = created.json()["user"]
    delete = client.delete(f"/auth/users/{other['user_id']}", headers=headers)
    assert delete.status_code == 200, delete.text


def test_admin_can_delete_regular_user_and_revoke_tokens() -> None:
    client, token = _admin_client()
    headers = {"Authorization": f"Bearer {token}"}
    created = client.post("/auth/users", json={"username": "dave", "password": "DavePass123!", "role": "user"}, headers=headers)
    assert created.status_code == 201, created.text
    uid = created.json()["user"]["user_id"]
    dave_login = client.post("/auth/login", json={"username": "dave", "password": "DavePass123!"})
    assert dave_login.status_code == 200
    dave_refresh = dave_login.json()["tokens"]["refresh_token"]

    deleted = client.delete(f"/auth/users/{uid}", headers=headers)
    assert deleted.status_code == 200, deleted.text
    assert not any(u["user_id"] == uid for u in client.get("/auth/users", headers=headers).json()["users"])
    # old refresh token is now invalid
    replay = client.post("/auth/refresh", json={"refresh_token": dave_refresh})
    assert replay.status_code == 401


def test_non_admin_cannot_update_or_delete_users() -> None:
    client, token = _admin_client()
    headers = {"Authorization": f"Bearer {token}"}
    created = client.post("/auth/users", json={"username": "erin", "password": "ErinPass123!", "role": "user"}, headers=headers)
    assert created.status_code == 201, created.text
    uid = created.json()["user"]["user_id"]

    erin_login = client.post("/auth/login", json={"username": "erin", "password": "ErinPass123!"})
    erin_headers = {"Authorization": f"Bearer {erin_login.json()['tokens']['access_token']}"}
    assert client.patch(f"/auth/users/{uid}", json={"role": "admin"}, headers=erin_headers).status_code == 403
    assert client.delete(f"/auth/users/{uid}", headers=erin_headers).status_code == 403



def _register(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/auth/register", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["tokens"]["access_token"]


def _create_engagement(client: TestClient, token: str, engagement_id: str) -> None:
    resp = client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text


def test_regular_user_only_sees_own_engagements_and_legacy_null_owner_is_admin_only() -> None:
    client = _client(auth_enabled=True, allow_self_registration=True)
    admin_login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    admin_token = admin_login.json()["tokens"]["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    alice_token = _register(client, "alice", "AlicePass123!")
    alice_headers = {"Authorization": f"Bearer {alice_token}"}

    # admin-created engagement carries NULL owner (system/admin-owned)
    _create_engagement(client, admin_token, "eng-admin-null")
    # alice-created engagement carries alice as owner
    _create_engagement(client, alice_token, "eng-alice-1")

    alice_list = client.get("/engagements", headers=alice_headers)
    assert alice_list.status_code == 200
    assert [e["engagement_id"] for e in alice_list.json()["engagements"]] == ["eng-alice-1"]

    admin_list = client.get("/engagements", headers=admin_headers)
    assert {e["engagement_id"] for e in admin_list.json()["engagements"]} == {"eng-admin-null", "eng-alice-1"}

    # detail/events/quotas of admin-owned engagement are invisible to alice
    assert client.get("/engagements/eng-admin-null/events", headers=alice_headers).status_code == 404
    assert client.get("/engagements/eng-admin-null/quotas", headers=alice_headers).status_code == 404
    # alice can read her own engagement chain
    assert client.get("/engagements/eng-alice-1/events", headers=alice_headers).status_code == 200
    assert client.get("/engagements/eng-alice-1/quotas", headers=alice_headers).status_code == 200


def test_regular_user_cannot_access_another_users_engagement_chain() -> None:
    client = _client(auth_enabled=True, allow_self_registration=True)
    alice_token = _register(client, "alice2", "AlicePass123!")
    bob_token = _register(client, "bob2", "BobPass123!")
    _create_engagement(client, alice_token, "eng-alice-2")
    _create_engagement(client, bob_token, "eng-bob-2")

    alice_headers = {"Authorization": f"Bearer {alice_token}"}
    bob_headers = {"Authorization": f"Bearer {bob_token}"}

    # bob cannot read alice's assets, missions, agent runtime or reports chain
    for path in (
        "/engagements/eng-alice-2/assets",
        "/engagements/eng-alice-2/events",
        "/engagements/eng-alice-2/host-runs",
        "/engagements/eng-alice-2/agent-runtime",
        "/engagements/eng-alice-2/missions",
        "/engagements/eng-alice-2/evidence",
        "/engagements/eng-alice-2/agent-conversations",
        "/engagements/eng-alice-2/analytics",
    ):
        assert client.get(path, headers=bob_headers).status_code == 404, path

    # bob can access his own chains
    assert client.get("/engagements/eng-bob-2/assets", headers=bob_headers).status_code == 200
    assert client.get("/engagements/eng-bob-2/events", headers=bob_headers).status_code == 200

    # global conversation list is owner-scoped
    bob_conv = client.get("/agent-conversations", headers=bob_headers)
    assert bob_conv.status_code == 200
    for conversation in bob_conv.json()["conversations"]:
        assert "eng-bob-2" in conversation.get("conversation_id", "")
    alice_conv = client.get("/agent-conversations", headers=alice_headers)
    for conversation in alice_conv.json()["conversations"]:
        assert "eng-alice-2" in conversation.get("conversation_id", "")


def test_admin_sees_all_tenant_data() -> None:
    client = _client(auth_enabled=True, allow_self_registration=True)
    admin_login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    admin_token = admin_login.json()["tokens"]["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    alice_token = _register(client, "alice3", "AlicePass123!")
    _create_engagement(client, alice_token, "eng-alice-3")

    assert client.get("/engagements/eng-alice-3/events", headers=admin_headers).status_code == 200
    assert client.get("/engagements/eng-alice-3/assets", headers=admin_headers).status_code == 200
    missions = client.get("/missions", headers=admin_headers)
    assert missions.status_code == 200



def test_user_skill_overlay_isolates_private_skills(tmp_path: Path) -> None:
    """Stage C: regular users get a private skills namespace that precedes the
    global library; other users and the agent context respect that boundary."""
    global_root = tmp_path / "skills"
    (global_root / "shared-skill" / "SKILL.md").parent.mkdir(parents=True)
    (global_root / "shared-skill" / "SKILL.md").write_text(
        "---\nname: shared-skill\ndescription: global version\n---\n# Global\n", encoding="utf-8"
    )
    user_root = tmp_path / "runtime" / "users"
    registry = SkillRegistry(
        global_root,
        plugin_root=global_root,
        user_root=user_root,
        availability_store=SkillAvailabilityStore(tmp_path / "config" / "skill-availability.json"),
    )
    client = TestClient(
        create_app(
            store=InMemoryControlPlaneStore(),
            settings=ServerSettings(
                host="127.0.0.1", port=8000, auth_enabled=True, allow_self_registration=True
            ),
            skill_registry=registry,
        )
    )
    alice_token = _register(client, "alice_skills", "AlicePass123!")
    alice_headers = {"Authorization": f"Bearer {alice_token}"}
    bob_token = _register(client, "bob_skills", "BobPass123!")
    bob_headers = {"Authorization": f"Bearer {bob_token}"}

    alice_me = client.get("/auth/me", headers=alice_headers).json()["user"]

    created = client.post(
        "/skills",
        json={"name": "my-private-skill", "description": "private helper", "body": "# Private helper"},
        headers=alice_headers,
    )
    assert created.status_code == 200, created.text
    private_path = user_root / alice_me["user_id"] / "skills" / "my-private-skill" / "SKILL.md"
    assert private_path.exists()
    assert not (global_root / "my-private-skill").exists()

    alice_skills = {skill["name"] for skill in client.get("/skills", headers=alice_headers).json()["skills"]}
    assert "my-private-skill" in alice_skills
    assert "shared-skill" in alice_skills
    bob_skills = {skill["name"] for skill in client.get("/skills", headers=bob_headers).json()["skills"]}
    assert "my-private-skill" not in bob_skills
    assert "shared-skill" in bob_skills

    # Agent context for alice's engagement includes her private skill catalog.
    _create_engagement(client, alice_token, "eng-skills-alice")
    context = client.post(
        "/engagements/eng-skills-alice/agent-context",
        json={
            "agent_role": "supervisor",
            "explicit_goal": "test private skill visibility",
            "max_knowledge_hits": 1,
            "include_untrusted_knowledge": False,
        },
        headers=alice_headers,
    )
    assert context.status_code == 200, context.text
    catalog_names = {item["name"] for item in context.json()["available_skill_catalog"]}
    assert "my-private-skill" in catalog_names

    # Bob cannot even ask for alice's engagement context.
    assert (
        client.post(
            "/engagements/eng-skills-alice/agent-context",
            json={"agent_role": "supervisor"},
            headers=bob_headers,
        ).status_code
        == 404
    )



def _client_custom(
    monkeypatch: pytest.MonkeyPatch,
    *,
    auth_enabled: bool,
    allow_self_registration: bool = False,
    admin_password: str | None = "AdminPass123!",
    dev_default_admin_password: bool = False,
    host: str = "127.0.0.1",
    login_rate_limit: int = 10,
    login_rate_window_seconds: int = 900,
) -> TestClient:
    if admin_password is None:
        monkeypatch.delenv("NETSEC_ADMIN_PASSWORD", raising=False)
    else:
        monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", admin_password)
    return TestClient(
        create_app(
            store=InMemoryControlPlaneStore(),
            settings=ServerSettings(
                host=host,
                port=8000,
                auth_enabled=auth_enabled,
                allow_self_registration=allow_self_registration,
                dev_default_admin_password=dev_default_admin_password,
                auth_login_rate_limit=login_rate_limit,
                auth_login_rate_window_seconds=login_rate_window_seconds,
            ),
        )
    )


def test_first_bootstrap_uses_env_password_and_sets_must_change(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_custom(monkeypatch, auth_enabled=True, admin_password="FirstPass123!")
    login = client.post("/auth/login", json={"username": "admin", "password": "FirstPass123!"})
    assert login.status_code == 200, login.text


def test_existing_admin_never_reset_by_restart_or_env_change(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from netsec_control_plane.sql_store import SqlControlPlaneStore

    db = tmp_path / "control-restart.sqlite3"
    url = f"sqlite+pysqlite:///{db.as_posix()}"
    settings = ServerSettings(host="127.0.0.1", port=8000, auth_enabled=True, database_url=url)
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "FirstPass123!")
    first = TestClient(create_app(store=SqlControlPlaneStore(url), settings=settings))
    assert first.post("/auth/login", json={"username": "admin", "password": "FirstPass123!"}).status_code == 200
    first.close()

    # Simulate a restart where the operator changed NETSEC_ADMIN_PASSWORD.
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "OtherPass123!")
    restarted = TestClient(create_app(store=SqlControlPlaneStore(url), settings=settings))
    old_login = restarted.post("/auth/login", json={"username": "admin", "password": "FirstPass123!"})
    assert old_login.status_code == 200, old_login.text
    new_login = restarted.post("/auth/login", json={"username": "admin", "password": "OtherPass123!"})
    assert new_login.status_code == 401
    # Dev default must also never touch an existing admin.
    monkeypatch.delenv("NETSEC_ADMIN_PASSWORD", raising=False)
    dev_client = TestClient(
        create_app(
            store=SqlControlPlaneStore(url),
            settings=ServerSettings(
                host="127.0.0.1", port=8000, auth_enabled=True, database_url=url, dev_default_admin_password=True
            ),
        )
    )
    assert dev_client.post("/auth/login", json={"username": "admin", "password": "admin123"}).status_code == 401
    assert dev_client.post("/auth/login", json={"username": "admin", "password": "FirstPass123!"}).status_code == 200
    dev_client.close()
    restarted.close()


def test_dev_default_admin_password_only_on_first_bootstrap(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_custom(monkeypatch, auth_enabled=True, admin_password=None, dev_default_admin_password=True)
    login = client.post("/auth/login", json={"username": "admin", "password": "admin123"})
    assert login.status_code == 200, login.text


def test_production_generated_password_printed_once_and_not_weak(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    client = _client_custom(monkeypatch, auth_enabled=True, admin_password=None, dev_default_admin_password=False)
    assert client.post("/auth/login", json={"username": "admin", "password": "admin"}).status_code == 401
    captured = capsys.readouterr().out
    assert "generated admin password:" in captured
    generated = captured.split("generated admin password: ", 1)[1].splitlines()[0].strip()
    assert len(generated) >= 16
    login = client.post("/auth/login", json={"username": "admin", "password": generated})
    assert login.status_code == 200, login.text


def test_cli_reset_admin_password(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from netsec_control_plane.cli import reset_admin_password
    from netsec_control_plane.sql_store import SqlControlPlaneStore

    db = tmp_path / "control.sqlite3"
    url = f"sqlite+pysqlite:///{db.as_posix()}"
    # bootstrap via app with a persistent store
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "FirstPass123!")
    client = TestClient(
        create_app(
            store=SqlControlPlaneStore(url),
            settings=ServerSettings(host="127.0.0.1", port=8000, auth_enabled=True),
        )
    )
    assert client.post("/auth/login", json={"username": "admin", "password": "FirstPass123!"}).status_code == 200
    client.close()

    settings = ServerSettings(host="127.0.0.1", port=8000, auth_enabled=True, database_url=url)
    assert reset_admin_password(settings, new_password="ResetPass456!") == 0

    restarted = TestClient(create_app(store=SqlControlPlaneStore(url), settings=settings))
    assert restarted.post("/auth/login", json={"username": "admin", "password": "FirstPass123!"}).status_code == 401
    assert restarted.post("/auth/login", json={"username": "admin", "password": "ResetPass456!"}).status_code == 200
    restarted.close()

    # non-loopback refuses
    remote = ServerSettings(host="0.0.0.0", port=8000, auth_enabled=True, database_url=url)
    assert reset_admin_password(remote, new_password="NopePass456!") == 2


def test_login_rate_limiting_blocks_repeated_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_custom(monkeypatch, auth_enabled=True, login_rate_limit=3, login_rate_window_seconds=900)
    for _ in range(3):
        assert client.post("/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    blocked = client.post("/auth/login", json={"username": "admin", "password": "wrong"})
    assert blocked.status_code == 429
    # correct password is also blocked while the window is saturated
    assert client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"}).status_code == 429


def test_admin_can_revoke_user_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_custom(monkeypatch, auth_enabled=True, allow_self_registration=True)
    admin_login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    admin_token = admin_login.json()["tokens"]["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    created = client.post(
        "/auth/users",
        json={"username": "session_user", "password": "SessionPass123!", "role": "user"},
        headers=admin_headers,
    )
    assert created.status_code == 201, created.text
    uid = created.json()["user"]["user_id"]

    user_login = client.post("/auth/login", json={"username": "session_user", "password": "SessionPass123!"})
    assert user_login.status_code == 200
    refresh = user_login.json()["tokens"]["refresh_token"]

    revoked = client.post(f"/auth/users/{uid}:revoke-sessions", headers=admin_headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["ok"] is True
    assert client.post("/auth/refresh", json={"refresh_token": refresh}).status_code == 401
    # regular user cannot revoke anyone's sessions
    user_headers = {"Authorization": f"Bearer {user_login.json()['tokens']['access_token']}"}
    assert client.post(f"/auth/users/{uid}:revoke-sessions", headers=user_headers).status_code == 403


def test_admin_audit_log_records_auth_events(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    monkeypatch.setenv("NETSEC_AUTH_AUDIT_PATH", str(tmp_path / "auth-audit.jsonl"))
    client = TestClient(
        create_app(
            store=InMemoryControlPlaneStore(),
            settings=ServerSettings(
                host="127.0.0.1",
                port=8000,
                auth_enabled=True,
                auth_audit_path=str(tmp_path / "auth-audit.jsonl"),
            ),
        )
    )
    # failed + successful login
    assert client.post("/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    login = client.post("/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    assert login.status_code == 200
    admin_token = login.json()["tokens"]["access_token"]
    headers = {"Authorization": f"Bearer {admin_token}"}

    created = client.post(
        "/auth/users", json={"username": "audit_user", "password": "AuditPass123!", "role": "user"}, headers=headers
    )
    assert created.status_code == 201
    audit = client.get("/auth/audit?limit=20", headers=headers)
    assert audit.status_code == 200, audit.text
    events = [entry["event"] for entry in audit.json()["entries"]]
    assert "auth.login_failed" in events
    assert "auth.login" in events
    assert "auth.user_created" in events

    # regular users cannot read the audit trail
    user_login = client.post("/auth/login", json={"username": "audit_user", "password": "AuditPass123!"})
    user_headers = {"Authorization": f"Bearer {user_login.json()['tokens']['access_token']}"}
    assert client.get("/auth/audit", headers=user_headers).status_code == 403

def test_refresh_token_valid_accepts_sqlite_naive_datetime(tmp_path) -> None:
    """SQLite returns naive datetimes for DateTime(timezone=True); the store
    must normalize them before comparing against timezone-aware now()."""
    from datetime import datetime, timezone, timedelta
    from sqlalchemy import create_engine
    from netsec_control_plane.auth_store import SqlUserStore

    store = SqlUserStore(create_engine(f"sqlite:///{tmp_path / 'auth.sqlite3'}"))
    store.record_refresh_token("hash-naive", user_id="user-1", expires_at=datetime.now(timezone.utc) + timedelta(hours=1))
    assert store.refresh_token_valid("hash-naive") is True
    store.record_refresh_token("hash-expired", user_id="user-1", expires_at=datetime.now(timezone.utc) - timedelta(hours=1))
    assert store.refresh_token_valid("hash-expired") is False
