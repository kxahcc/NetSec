from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


def _app(tmp_path: Path):
    settings = runtime_v3_settings(tmp_path, auth_enabled=False)
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    return create_app(
        settings=settings,
        model_config_store=model_store,
    )


def test_fresh_install_onboarding_can_complete_only_after_model_or_skip(
    tmp_path: Path,
) -> None:
    app = _app(tmp_path)
    with TestClient(app) as client:
        status = client.get("/runtime-v3/onboarding")
        assert status.status_code == 200, status.text
        view = status.json()
        assert view["required"] is True
        assert view["completed"] is False
        assert view["model_configured"] is False
        assert view["environment_profile_count"] > 0
        assert view["recommended_environment_profile"] == "kali-full"

        blocked = client.post(
            "/runtime-v3/onboarding:complete",
            json={"skipped": False},
        )
        assert blocked.status_code == 409
        assert "model provider" in blocked.json()["detail"]

        configured = client.put(
            "/model-provider",
            json={
                "provider": "deepseek_official",
                "backend": "auto",
                "model": "deepseek-flash",
                "auth_env": "DEEPSEEK_API_KEY",
                "api_key": "test-only-local-key",
                "actor_id": "admin",
            },
        )
        assert configured.status_code == 200, configured.text
        refreshed = client.get("/runtime-v3/onboarding").json()
        assert refreshed["model_configured"] is True

        completed = client.post(
            "/runtime-v3/onboarding:complete",
            json={"skipped": False},
        )
        assert completed.status_code == 200, completed.text
        assert completed.json()["completed"] is True
        assert completed.json()["skipped"] is False
        assert completed.json()["required"] is False
        assert (tmp_path / "config" / "onboarding.json").is_file()

    reopened = TestClient(_app(tmp_path))
    with reopened as client:
        persisted = client.get("/runtime-v3/onboarding").json()
        assert persisted["completed"] is True
        assert persisted["required"] is False


def test_onboarding_skip_is_durable_and_existing_project_is_not_forced(
    tmp_path: Path,
) -> None:
    app = _app(tmp_path)
    with TestClient(app) as client:
        skipped = client.post(
            "/runtime-v3/onboarding:complete",
            json={"skipped": True},
        )
        assert skipped.status_code == 200, skipped.text
        assert skipped.json()["skipped"] is True
        assert skipped.json()["required"] is False

    project_root = tmp_path / "existing-project"
    app_existing = _app(project_root)
    with TestClient(app_existing) as client:
        created = client.post(
            "/runtime-v3/projects",
            json={
                "title": "Existing project",
                "targets": ["example.test"],
            },
        )
        assert created.status_code == 201, created.text
        view = client.get("/runtime-v3/onboarding").json()
        assert view["project_count"] == 1
        assert view["required"] is False


def test_corrupt_onboarding_marker_is_reported_without_crashing(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "config" / "onboarding.json"
    marker.parent.mkdir(parents=True)
    marker.write_text("{not-json", encoding="utf-8")
    with TestClient(_app(tmp_path)) as client:
        response = client.get("/runtime-v3/onboarding")
        assert response.status_code == 200
        assert response.json()["marker_valid"] is False
        assert response.json()["completed"] is False
