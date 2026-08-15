"""Authentication foundation tests (multi-tenant stage A)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from fastapi.testclient import TestClient

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app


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
