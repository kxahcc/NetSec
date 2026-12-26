from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
    ModelProviderRoute,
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
from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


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
    main_agent = next(item for item in definitions if item.role == "main_agent")
    assert main_agent.delegation_enabled is True


def test_model_config_persists_v3_role_override_and_rejects_retired_roles(tmp_path: Path) -> None:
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

    with pytest.raises(ValueError, match="unsupported model role"):
        store.update_role_profile(
            "host_pentest",
            ModelRoleProfileUpdate(actor_id="operator"),
        )

    retired_store = _store(tmp_path / "retired")
    retired_store.config_path.parent.mkdir(parents=True, exist_ok=True)
    retired_store.config_path.write_text(
        json.dumps(
            {
                "schema_version": "netsec-v2-model-provider/1",
                "provider": "deepseek_official",
                "backend": "litellm",
                "model": "deepseek-flash",
                "base_url": "https://api.deepseek.com",
                "api_path": "/chat/completions",
                "auth_env": "DEEPSEEK_API_KEY",
                "role_profiles": {},
                "updated_by": "operator",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported model provider config schema"):
        retired_store.get_config_document()


def test_runtime_v3_role_api_exposes_and_persists_domain_role(tmp_path: Path) -> None:
    store = _store(tmp_path)
    client = TestClient(
        create_app(
            settings=runtime_v3_settings(tmp_path),
            model_config_store=store,
        )
    )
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
            "reasoning_effort": "medium",
            "actor_id": "operator",
        },
    )
    assert update.status_code == 200
    reread = client.get("/model-provider/v3-roles").json()
    profile = next(item for item in reread["role_profiles"] if item["role"] == "web_security_analyst")
    assert profile["inherit_default"] is False
    assert profile["model"] == "deepseek-flash"
    assert profile["reasoning_effort"] == "medium"
    client.close()


def test_model_catalog_api_exposes_litellm_metadata(tmp_path: Path) -> None:
    store = _store(tmp_path)
    client = TestClient(
        create_app(
            settings=runtime_v3_settings(tmp_path),
            model_config_store=store,
        )
    )
    response = client.get(
        "/model-provider/models?provider=deepseek_official&query=deepseek-flash"
    )
    assert response.status_code == 200, response.text
    models = response.json()["models"]
    entry = next(item for item in models if item["model"] == "deepseek-flash")
    assert entry["context_window_tokens"] == 1_000_000
    assert entry["input_cost_per_million"] == 0.3
    assert entry["supports_reasoning"] is True
    assert "medium" in entry["reasoning_effort_options"]

    custom = client.get("/model-provider/models?provider=openai_compatible")
    assert custom.status_code == 200
    assert custom.json()["models"] == []
    client.close()


def test_model_provider_choices_expose_configured_routes_for_tasks(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    store.update_role_profile(
        "cryptography_analyst",
        ModelRoleProfileUpdate(
            inherit_default=False,
            provider="deepseek_official",
            backend="litellm",
            model="deepseek-v4-pro",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            auth_env="DEEPSEEK_API_KEY",
            reasoning_effort="high",
            actor_id="operator",
        ),
    )
    client = TestClient(
        create_app(settings=runtime_v3_settings(tmp_path), model_config_store=store)
    )

    response = client.get("/model-provider/choices")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["schema_version"] == "netsec.model_provider_choices/1"
    assert len({item["choice_id"] for item in payload["choices"]}) == len(payload["choices"])
    default = next(item for item in payload["choices"] if item["is_default"])
    assert default["choice_id"] == payload["default_choice_id"]
    custom = next(
        item for item in payload["choices"] if item["route"]["model"] == "deepseek-v4-pro"
    )
    assert custom["configured"] is True
    assert custom["route"]["model"] == "deepseek-v4-pro"
    assert "cryptography_analyst" in custom["roles"]
    assert custom["supports_reasoning"] is True
    assert "high" in custom["reasoning_effort_options"]
    client.close()


def test_retired_domain_role_overrides_are_rejected(tmp_path: Path) -> None:
    store = _store(tmp_path / "retired-domain-role")
    store.config_path.parent.mkdir(parents=True, exist_ok=True)
    store.config_path.write_text(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_model_provider/1",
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

    with pytest.raises(ValueError, match="unsupported model role"):
        store.get_config_document()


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
    assert task.metadata["model_bindings"]["planner"]["model"] == "model-web"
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


def test_task_model_route_and_reasoning_override_only_change_the_primary_model(
    tmp_path: Path,
) -> None:
    statuses = {
        "main_agent": _status("provider-main", "model-main"),
        "web_security_analyst": _status("provider-web", "model-web"),
        "cryptography_analyst": _status("provider-crypto", "model-crypto"),
        "evidence_judge": _status("provider-judge", "model-judge"),
        "objective_verifier": _status("provider-verifier", "model-verifier"),
    }
    observed: list[dict[str, object]] = []
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda role: statuses[role],
        secret_provider=lambda: {},
        provider_factory=lambda status: observed.append(dict(status)) or SimpleNamespace(),
    )
    route = ModelProviderRoute(
        provider="provider-crypto",
        backend="litellm",
        model="model-crypto",
        base_url="https://models.example.test/v1",
        api_path="/chat/completions",
        auth_env="MODEL_KEY",
    )
    request = RuntimeV3RunRequest(
        objective="Override the primary model for this task only.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
        model_route=route,
        reasoning_effort="high",
    )

    task = manager._task_for("run-model-override", request)

    bindings = task.metadata["model_bindings"]
    assert bindings["planner"]["provider"] == "provider-crypto"
    assert bindings["planner"]["model"] == "model-crypto"
    assert bindings["planner"]["reasoning_effort"] == "high"
    assert bindings["roles"]["web_security_analyst"]["provider"] == "provider-crypto"
    assert bindings["roles"]["web_security_analyst"]["reasoning_effort"] == "high"
    assert bindings["judge"]["model"] == "model-judge"
    assert bindings["objective_verifier"]["model"] == "model-verifier"

    manager._production_bundle(task, request)
    assert observed[0]["provider"] == "provider-crypto"
    assert observed[0]["model"] == "model-crypto"
    assert observed[0]["reasoning_effort"] == "high"
    assert observed[1]["model"] == "model-judge"
    manager.store.close()


def test_task_model_route_override_rejects_routes_missing_from_settings(
    tmp_path: Path,
) -> None:
    statuses = {
        "main_agent": _status("provider-main", "model-main"),
        "web_security_analyst": _status("provider-web", "model-web"),
        "cryptography_analyst": _status("provider-crypto", "model-crypto"),
        "evidence_judge": _status("provider-judge", "model-judge"),
        "objective_verifier": _status("provider-verifier", "model-verifier"),
    }
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda role: statuses[role],
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Reject an unconfigured model route.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
        model_route=ModelProviderRoute(
            provider="rogue-provider",
            backend="litellm",
            model="rogue-model",
            auth_env="ROGUE_KEY",
        ),
    )

    with pytest.raises(ValueError, match="not configured in model settings"):
        manager._task_for("run-model-override-denied", request)
    manager.store.close()


def test_delegated_role_model_uses_the_run_frozen_binding(tmp_path: Path) -> None:
    statuses = {
        "main_agent": _status("provider-main", "model-main"),
        "web_security_analyst": _status("provider-web", "model-web"),
        "cryptography_analyst": _status("provider-crypto", "model-crypto-old"),
        "evidence_judge": _status("provider-judge", "model-judge"),
        "objective_verifier": _status("provider-verifier", "model-verifier"),
    }
    observed: list[dict[str, object]] = []
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda role: statuses[role],
        secret_provider=lambda: {},
        provider_factory=lambda status: observed.append(dict(status))
        or SimpleNamespace(),
    )
    request = RuntimeV3RunRequest(
        objective="Keep delegated models frozen after configuration changes.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
    )
    task = manager._task_for("run-frozen-delegation", request)
    bundle = manager._production_bundle(task, request)
    statuses["cryptography_analyst"].provider = "provider-crypto"
    statuses["cryptography_analyst"].model = "model-crypto-new"

    bundle.delegation_port.model_for_role("cryptography_analyst")

    selected = observed[-1]
    assert selected["provider"] == "provider-crypto"
    assert selected["model"] == "model-crypto-old"
    assert selected["role"] == "cryptography_analyst"
    assert (
        task.metadata["model_bindings"]["roles"]["cryptography_analyst"]["model"]
        == "model-crypto-old"
    )
    manager.store.close()
