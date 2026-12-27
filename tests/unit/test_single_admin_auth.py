from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from netsec_control_plane import create_app  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import (  # noqa: E402
    runtime_v3_settings,
)


def _client(tmp_path: Path, *, auth_enabled: bool = True) -> TestClient:
    return TestClient(
        create_app(
            settings=runtime_v3_settings(tmp_path, auth_enabled=auth_enabled)
        )
    )


def test_single_admin_first_run_setup_login_password_change_and_logout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_ADMIN_PASSWORD", raising=False)
    with _client(tmp_path) as client:
        status = client.get("/auth/status")
        assert status.status_code == 200
        assert status.json() == {
            "auth_enabled": True,
            "setup_required": True,
            "setup_allowed": True,
            "current_user": None,
        }
        assert client.get("/runtime-v3/projects").status_code == 401

        setup = client.post("/auth/setup", json={"password": "AdminPass123!"})
        assert setup.status_code == 200, setup.text
        assert setup.json()["user"]["user_id"] == "admin"
        assert setup.json()["user"]["username"] == "admin"
        assert "role" not in setup.json()["user"]
        assert client.get("/runtime-v3/projects").status_code == 200
        assert client.post(
            "/auth/setup", json={"password": "AnotherPass123!"}
        ).status_code == 409

        assert client.post(
            "/auth/login",
            json={"username": "admin", "password": "wrong-password"},
        ).status_code == 401
        assert client.post(
            "/auth/login",
            json={"username": "admin", "password": "AdminPass123!"},
        ).status_code == 200

        changed = client.post(
            "/auth/password",
            json={
                "current_password": "AdminPass123!",
                "new_password": "UpdatedPass123!",
            },
        )
        assert changed.status_code == 200, changed.text
        assert changed.json()["reauth_required"] is True
        assert client.get("/runtime-v3/projects").status_code == 401
        assert client.post(
            "/auth/login",
            json={"username": "admin", "password": "AdminPass123!"},
        ).status_code == 401
        assert client.post(
            "/auth/login",
            json={"username": "admin", "password": "UpdatedPass123!"},
        ).status_code == 200
        assert client.post("/auth/logout", json={}).status_code == 200
        assert client.get("/runtime-v3/projects").status_code == 401

        assert client.post(
            "/auth/register",
            json={"username": "user", "password": "UserPass123!"},
        ).status_code in {404, 405}
        assert client.get("/auth/users").status_code == 404
        assert client.post(
            "/auth/refresh",
            json={"refresh_token": "x" * 32},
        ).status_code in {404, 405}


def test_single_admin_password_can_bootstrap_from_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "EnvAdminPass123!")
    with _client(tmp_path) as client:
        status = client.get("/auth/status").json()
        assert status["auth_enabled"] is True
        assert status["setup_required"] is False
        assert client.post(
            "/auth/login",
            json={"username": "admin", "password": "EnvAdminPass123!"},
        ).status_code == 200


def test_non_loopback_auth_requires_bootstrap_password(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_ADMIN_PASSWORD", raising=False)
    settings = runtime_v3_settings(
        tmp_path,
        auth_enabled=True,
        host="0.0.0.0",
    )
    with pytest.raises(RuntimeError, match="NETSEC_ADMIN_PASSWORD"):
        create_app(settings=settings)


def test_single_admin_login_rate_limit_is_enforced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "EnvAdminPass123!")
    settings = runtime_v3_settings(
        tmp_path,
        auth_enabled=True,
        auth_login_rate_limit=2,
    )
    with TestClient(create_app(settings=settings)) as client:
        for _ in range(2):
            assert client.post(
                "/auth/login",
                json={"username": "admin", "password": "wrong-password"},
            ).status_code == 401
        blocked = client.post(
            "/auth/login",
            json={"username": "admin", "password": "wrong-password"},
        )
        assert blocked.status_code == 429
