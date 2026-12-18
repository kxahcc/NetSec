from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
    ModelRoleProfileUpdate,
)
from netsec_control_plane.runtime_v3_model_roles import (  # noqa: E402
    CORE_MODEL_ROLES,
    runtime_v3_model_role_definitions,
)
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_agent_framework.runtime_v3 import RuntimeV3SQLiteStore  # noqa: E402


def _status(provider: str, model: str) -> SimpleNamespace:
    return SimpleNamespace(
        configured=True,
        provider=provider,
        model=model,
        base_url="https://models.example.test/v1",
        api_path="/chat/completions",
        auth_env="MODEL_KEY",
        backend="litellm",
    )


def _store(tmp_path: Path) -> LocalModelConfigStore:
    return LocalModelConfigStore(
        ModelProviderDefaults(
            provider="deepseek_official",
            backend="litellm",
            model="deepseek-flash",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            auth_env="DEEPSEEK_API_KEY",
        ),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={"DEEPSEEK_API_KEY": "test-value", "OPENAI_API_KEY": "test-value"},
    )


def test_runtime_v3_model_role_catalog_is_runtime_roles_not_legacy_pipeline_roles() -> None:
    definitions = runtime_v3_model_role_definitions()
    names = [item.role for item in definitions]

    assert names[:3] == list(CORE_MODEL_ROLES)
    assert len(names) == 22
    assert "web_security_analyst" in names
    assert "cryptography_analyst" in names
    assert "ctf_solver" in names
    assert "evaluated_challenge_solver" in names
    assert "host_pentest" not in names
    assert "cloud_and_adversarial_security_analyst" not in names
    assert "web_asset_intelligence" not in names
    assert "report_writer" not in names
    assert all(item.group in {"core", "domain"} for item in definitions)
    assert all(item.domains or item.group == "core" for item in definitions)


def test_model_config_persists_v3_role_override_and_migrates_legacy_overrides(tmp_path: Path) -> None:
    store = _store(tmp_path)
    status = store.update_role_profile(
        "web_security_analyst",
        ModelRoleProfileUpdate(
            inherit_default=False,
            provider="deepseek_official",
            backend="litellm",
            model="deepseek-flash",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            auth_env="DEEPSEEK_API_KEY",
            actor_id="operator",
        ),
    )
    assert status.role == "web_security_analyst"
    assert status.inherit_default is False
    persisted = store.get_config_document().role_profiles["web_security_analyst"]
    assert persisted.model == "deepseek-flash"
    assert persisted.inherit_default is False

    legacy_store = _store(tmp_path / "legacy")
    legacy_store.config_path.parent.mkdir(parents=True, exist_ok=True)
    legacy_store.config_path.write_text(
        json.dumps(
            {
                "schema_version": "netsec-v2-model-provider/1",
                "provider": "deepseek_official",
                "backend": "litellm",
                "model": "deepseek-flash",
                "base_url": "https://api.deepseek.com",
                "api_path": "/chat/completions",
                "auth_env": "DEEPSEEK_API_KEY",
                "role_profiles": {
                    "host_pentest": {
                        "role": "host_pentest",
                        "inherit_default": False,
                        "inherit_budget_default": True,
                        "provider": "openai",
                        "backend": "litellm",
                        "model": "main-custom",
                        "base_url": "https://api.openai.com/v1",
                        "api_path": "/chat/completions",
                        "auth_env": "OPENAI_API_KEY",
                    },
                    "evidence_judge": {
                        "role": "evidence_judge",
                        "inherit_default": False,
                        "inherit_budget_default": True,
                        "provider": "deepseek_official",
                        "backend": "litellm",
                        "model": "judge-custom",
                        "base_url": "https://api.deepseek.com",
                        "api_path": "/chat/completions",
                        "auth_env": "DEEPSEEK_API_KEY",
                    },
                },
                "updated_by": "operator",
            }
        ),
        encoding="utf-8",
    )
    migrated = legacy_store.get_config_document()
    assert migrated.role_profiles["main_agent"].model == "main-custom"
    assert migrated.role_profiles["objective_verifier"].model == "judge-custom"
    assert legacy_store.get_role_status("main_agent").model == "main-custom"


def test_runtime_v3_role_api_exposes_and_persists_domain_role(tmp_path: Path) -> None:
    store = _store(tmp_path)
    client = TestClient(create_app(store=InMemoryControlPlaneStore(), model_config_store=store))
    response = client.get("/model-provider/v3-roles")
    assert response.status_code == 200
    body = response.json()
    names = [item["role"] for item in body["roles"]]
    assert "main_agent" in names
    assert "web_security_analyst" in names
    assert len(body["role_profiles"]) == len(body["roles"])

    update = client.put(
        "/model-provider/roles/web_security_analyst",
        json={
            "inherit_default": False,
            "provider": "deepseek_official",
            "backend": "litellm",
            "model": "deepseek-flash",
            "base_url": "https://api.deepseek.com",
            "api_path": "/chat/completions",
            "auth_env": "DEEPSEEK_API_KEY",
            "actor_id": "operator",
        },
    )
    assert update.status_code == 200
    reread = client.get("/model-provider/v3-roles").json()
    profile = next(item for item in reread["role_profiles"] if item["role"] == "web_security_analyst")
    assert profile["inherit_default"] is False
    assert profile["model"] == "deepseek-flash"
    client.close()


def test_legacy_domain_role_overrides_migrate_to_split_replacements(tmp_path: Path) -> None:
    store = _store(tmp_path / "domain-role-migration")
    store.config_path.parent.mkdir(parents=True, exist_ok=True)
    store.config_path.write_text(
        json.dumps(
            {
                "schema_version": "netsec-v2-model-provider/1",
                "provider": "deepseek_official",
                "backend": "litellm",
                "model": "deepseek-flash",
                "base_url": "https://api.deepseek.com",
                "api_path": "/chat/completions",
                "auth_env": "DEEPSEEK_API_KEY",
                "role_profiles": {
                    "cloud_and_adversarial_security_analyst": {
                        "role": "cloud_and_adversarial_security_analyst",
                        "inherit_default": False,
                        "provider": "deepseek_official",
                        "backend": "litellm",
                        "model": "legacy-cloud-adversarial",
                        "base_url": "https://api.deepseek.com",
                        "api_path": "/chat/completions",
                        "auth_env": "DEEPSEEK_API_KEY",
                    },
                    "binary_and_exploitation_analyst": {
                        "role": "binary_and_exploitation_analyst",
                        "inherit_default": False,
                        "provider": "deepseek_official",
                        "backend": "litellm",
                        "model": "legacy-binary",
                        "base_url": "https://api.deepseek.com",
                        "api_path": "/chat/completions",
                        "auth_env": "DEEPSEEK_API_KEY",
                    },
                    "adversarial_security_analyst": {
                        "role": "adversarial_security_analyst",
                        "inherit_default": False,
                        "provider": "deepseek_official",
                        "backend": "litellm",
                        "model": "canonical-adversarial",
                        "base_url": "https://api.deepseek.com",
                        "api_path": "/chat/completions",
                        "auth_env": "DEEPSEEK_API_KEY",
                    },
                },
                "updated_by": "operator",
            }
        ),
        encoding="utf-8",
    )

    migrated = store.get_config_document()
    assert migrated.role_profiles["cloud_security_analyst"].model == "legacy-cloud-adversarial"
    assert migrated.role_profiles["adversarial_security_analyst"].model == "canonical-adversarial"
    assert migrated.role_profiles["binary_and_pwn_analyst"].model == "legacy-binary"


def test_v3_execution_binds_domain_judge_verifier_and_delegated_role_models(tmp_path: Path) -> None:
    statuses = {
        "main_agent": _status("provider-main", "model-main"),
        "web_security_analyst": _status("provider-web", "model-web"),
        "cryptography_analyst": _status("provider-crypto", "model-crypto"),
        "evidence_judge": _status("provider-judge", "model-judge"),
        "objective_verifier": _status("provider-verifier", "model-verifier"),
    }
    observed: list[object] = []
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda role: statuses[role],
        secret_provider=lambda: {},
        provider_factory=lambda status: observed.append(dict(status)) or SimpleNamespace(),
    )
    request = RuntimeV3RunRequest(
        objective="Validate the Runtime V3 model-role binding.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
    )
    task = manager._task_for("run-v3-role-binding", request)
    assert task.agent_profile is not None
    assert task.agent_profile.role == "web_security_analyst"
    assert task.metadata["model_binding"]["model"] == "model-web"
    assert task.metadata["model_bindings"]["judge"]["model"] == "model-judge"
    assert task.metadata["model_bindings"]["objective_verifier"]["model"] == "model-verifier"

    bundle = manager._production_bundle(task, request)
    assert [item["model"] for item in observed] == [
        "model-web",
        "model-judge",
        "model-verifier",
    ]
    bundle.delegation_port.model_for_role("cryptography_analyst")
    assert observed[-1]["model"] == "model-crypto"
    manager._model_for_role("web_security_analyst", reasoning_effort="high")
    assert observed[-1]["reasoning_effort"] == "high"
    manager.store.close()
