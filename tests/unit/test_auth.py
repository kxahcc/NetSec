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
