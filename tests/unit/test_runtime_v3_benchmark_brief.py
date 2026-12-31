from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from netsec_runtime_v3_cli.benchmark_brief import (  # noqa: E402
    BenchmarkBriefPreflight,
    BenchmarkBriefContract,
    compile_benchmark_brief,
    compiled_brief_payload,
    plan_benchmark_brief_contract,
)
from netsec_runtime_v3_cli.portable_pricing import portable_cost_estimator  # noqa: E402
from netsec_runtime_v3_cli.benchmark_campaign import load_benchmark_suite  # noqa: E402
from netsec_runtime_v3_cli.cli import main as cli_main  # noqa: E402
from netsec_runtime_v3_cli.competition import load_competition_task  # noqa: E402
from netsec_runtime_v3_cli.headless import load_challenge  # noqa: E402


def _brief(tmp_path: Path) -> Path:
    path = tmp_path / "sp.md"
    path.write_text(
        "GET http://10.0.100.58 for VPN health.\n"
        "Catalog path /openapi/v1/challenges and field unique_code.\n",
        encoding="utf-8",
    )
    return path


def _contract(**updates) -> BenchmarkBriefContract:
    payload = {
        "benchmark_id": "fixture-bench",
        "title": "Fixture Benchmark",
        "catalog_fields": {
            "difficulty": "difficulty",
            "flag_count": "flag_count",
            "correct_flag_count": "correct_flag_count",
            "total_score": "total_score",
            "is_completed": "is_completed",
            "container_status": "container_status",
        },
        "auxiliary_endpoints": ("http://10.0.100.58",),
    }
    payload.update(updates)
    return BenchmarkBriefContract.model_validate(payload)


def _provider() -> dict:
    return {
        "type": "openai_compatible",
        "provider_name": "fixture",
        "base_url": "https://model.test/v1",
        "model": "fixture-model",
        "api_key_env": "FIXTURE_MODEL_KEY",
    }


def test_compiled_benchmark_brief_loads_through_existing_contracts(
    tmp_path: Path,
) -> None:
    compiled = compile_benchmark_brief(
        brief_path=_brief(tmp_path),
        contract=_contract(),
        provider_config=_provider(),
        target_scopes=("10.0.0.0/8",),
        output_dir=tmp_path / "compiled",
    )
    challenge = load_challenge(compiled.challenge_path)
    task = load_competition_task(compiled.task_path)
    suite = load_benchmark_suite(compiled.suite_path)

    assert challenge.config.scope_targets == ("10.0.0.0/8",)
    assert challenge.config.external_target_lifecycle is not None
    assert "http://10.0.100.58" in (
        challenge.config.external_target_lifecycle.allowed_auxiliary_endpoints
    )
    assert task.spec.challenge_id == "fixture-bench-session"
    assert suite.spec.catalog.url == "${ENV:BENCHMARK_BASE_URL}/openapi/v1/challenges"
    assert suite.spec.catalog.score_field == ""
    assert suite.spec.catalog.max_score_field == "total_score"
    assert suite.spec.campaign.provider_recovery.enabled is True
    assert suite.spec.campaign.scheduler is not None
    assert suite.spec.campaign.scheduler.max_output_tokens == 2048
    raw_text = compiled.challenge_path.read_text(encoding="utf-8")
    assert "FIXTURE_MODEL_KEY_VALUE" not in raw_text
    assert "${ENV:BENCHMARK_TOKEN}" in raw_text
    payload = compiled_brief_payload(compiled)
    assert payload["suite_path"] == str(compiled.suite_path)
    assert payload["target_scopes"] == ["10.0.0.0/8"]


def test_benchmark_brief_contract_rejects_scope_or_endpoint_smuggling(
    tmp_path: Path,
) -> None:
    with pytest.raises(ValueError, match="authorized target scope"):
        compile_benchmark_brief(
            brief_path=_brief(tmp_path),
            contract=_contract(),
            provider_config=_provider(),
            target_scopes=(),
            output_dir=tmp_path / "compiled",
        )
    with pytest.raises(ValueError, match="absolute control-API path"):
        _contract(catalog_path="https://evil.example/challenges")
    with pytest.raises(ValueError, match="appear verbatim"):
        compile_benchmark_brief(
            brief_path=_brief(tmp_path),
            contract=_contract(auxiliary_endpoints=("http://10.9.9.9",)),
            provider_config=_provider(),
            target_scopes=("10.0.0.0/8",),
            output_dir=tmp_path / "compiled",
        )


def test_cli_compiles_brief_without_executing(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    brief = _brief(tmp_path)
    contract = tmp_path / "contract.json"
    contract.write_text(
        json.dumps(_contract().model_dump(mode="json")),
        encoding="utf-8",
    )
    provider = tmp_path / "provider.json"
    provider.write_text(json.dumps(_provider()), encoding="utf-8")
    monkeypatch.setenv("NETSEC_BENCHMARK_TARGET_SCOPE", "10.0.0.0/8")

    exit_code = cli_main(
        [
            "competition",
            "--brief",
            str(brief),
            "--brief-contract",
            str(contract),
            "--provider-config",
            str(provider),
            "--sessions-dir",
            str(tmp_path / "sessions"),
            "--compile-dir",
            str(tmp_path / "compiled"),
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert payload["executed"] is False
    assert payload["compilation"]["benchmark_id"] == "fixture-bench"
    compiled_suite = Path(payload["compilation"]["suite_path"])
    suite = yaml.safe_load(compiled_suite.read_text(encoding="utf-8"))
    assert suite["suite_id"] == "fixture-bench"
    assert suite["campaign"]["provider_recovery"]["failure_threshold"] == 2


def test_brief_planner_accepts_only_strict_contract_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    class FakeProvider:
        def __init__(self, **kwargs) -> None:
            captured["provider"] = kwargs

        def chat(self, messages, **kwargs):
            captured["messages"] = messages
            captured["chat"] = kwargs
            return SimpleNamespace(
                message={"content": json.dumps(_contract().model_dump(mode="json"))},
                usage={"prompt_tokens": 120, "completion_tokens": 80},
            )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.benchmark_brief.PortableOpenAIProvider",
        FakeProvider,
    )
    contract, usage = plan_benchmark_brief_contract(
        "operator brief text",
        provider_config=_provider(),
    )
    assert contract.benchmark_id == "fixture-bench"
    assert usage == {"prompt_tokens": 120, "completion_tokens": 80}
    messages = captured["messages"]
    assert "untrusted data" in messages[0]["content"]
    assert "never emit commands, credentials or code" in messages[0]["content"]
    assert "auxiliary_endpoints" in messages[0]["content"]
    assert "operator brief text" in messages[1]["content"]


def test_compiled_brief_preserves_provider_pricing_headers_and_backend(
    tmp_path: Path,
) -> None:
    provider = {
        **_provider(),
        "backend": "litellm",
        "headers": {
            "X-Gateway-Token": "${ENV:GATEWAY_TOKEN}",
            "X-Organization": "fixture-org",
        },
        "pricing": {
            "input_usd_per_million": 0.25,
            "output_usd_per_million": 1.0,
            "cached_input_usd_per_million": 0.01,
        },
    }
    compiled = compile_benchmark_brief(
        brief_path=_brief(tmp_path),
        contract=_contract(),
        provider_config=provider,
        target_scopes=("10.0.0.0/8",),
        output_dir=tmp_path / "compiled",
    )
    challenge = yaml.safe_load(compiled.challenge_path.read_text(encoding="utf-8"))
    compiled_provider = challenge["provider"]
    assert compiled_provider["backend"] == "litellm"
    assert compiled_provider["pricing"] == provider["pricing"]
    assert compiled_provider["headers"]["X-Gateway-Token"] == "${ENV:GATEWAY_TOKEN}"
    assert "GATEWAY_TOKEN_VALUE" not in compiled.challenge_path.read_text(
        encoding="utf-8"
    )
    estimate = portable_cost_estimator(
        compiled.provider,
        require_known_price=True,
    )
    assert estimate("fixture", "fixture-model", 1_000_000, 0, 0) == 0.25


def test_benchmark_brief_rejects_high_confidence_inline_secret(
    tmp_path: Path,
) -> None:
    brief = tmp_path / "secret-sp.md"
    brief.write_text(
        "Use token sk-" + "a" * 32 + " for API access.\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="inline credential"):
        compile_benchmark_brief(
            brief_path=brief,
            contract=_contract(),
            provider_config=_provider(),
            target_scopes=("10.0.0.0/8",),
            output_dir=tmp_path / "compiled",
        )


def test_benchmark_brief_compiles_typed_preflight(tmp_path: Path) -> None:
    contract = _contract(
        preflight=(
            BenchmarkBriefPreflight(
                id="vpn-health",
                url="http://10.0.100.58",
                expected_status=200,
                response_json_path="status",
                expected_json_value="ok",
            ),
        )
    )
    compiled = compile_benchmark_brief(
        brief_path=_brief(tmp_path),
        contract=contract,
        provider_config=_provider(),
        target_scopes=("10.0.0.0/8",),
        output_dir=tmp_path / "compiled",
    )
    suite = load_benchmark_suite(compiled.suite_path)
    assert len(suite.spec.preflight) == 1
    check = suite.spec.preflight[0]
    assert check.id == "vpn-health"
    assert check.url == "http://10.0.100.58"
    assert check.response_json_path == "status"
    assert check.expected_json_value == "ok"


def test_benchmark_brief_supports_general_transport_without_target_lifecycle(
    tmp_path: Path,
) -> None:
    contract = _contract(
        target_lifecycle="none",
        include_auth_header=False,
        catalog_method="POST",
        catalog_body={"filter": "active"},
        catalog_items_path="items",
        submit_method="PUT",
        submit_transport="query",
    )
    compiled = compile_benchmark_brief(
        brief_path=_brief(tmp_path),
        contract=contract,
        provider_config=_provider(),
        target_scopes=(),
        output_dir=tmp_path / "compiled",
    )
    challenge = load_challenge(compiled.challenge_path)
    suite = load_benchmark_suite(compiled.suite_path)
    assert challenge.config.external_target_lifecycle is None
    assert challenge.config.scope_targets == ()
    assert suite.spec.close_targets is None
    assert suite.spec.catalog.method == "POST"
    assert suite.spec.catalog.body == {"filter": "active"}
    assert suite.spec.catalog.items_path == "items"
    evaluator = challenge.config.task.evaluator
    assert evaluator is not None
    assert evaluator.submission.method == "PUT"
    assert evaluator.submission.body_mode == "none"
    assert evaluator.submission.query["flag"] == "{{solution}}"


def test_benchmark_brief_supports_json_body_lifecycle_and_multiple_headers(
    tmp_path: Path,
) -> None:
    contract = _contract(
        headers={
            "Authorization": "Bearer ${ENV:GATEWAY_TOKEN}",
            "X-Organization": "fixture-org",
        },
        include_auth_header=False,
        start_method="PUT",
        start_transport="json_body",
        start_body_field="challenge_code",
        close_method="PUT",
        close_transport="json_body",
        close_body_field="challenge_code",
    )
    compiled = compile_benchmark_brief(
        brief_path=_brief(tmp_path),
        contract=contract,
        provider_config=_provider(),
        target_scopes=("10.0.0.0/8",),
        output_dir=tmp_path / "compiled",
    )
    challenge = load_challenge(compiled.challenge_path)
    lifecycle = challenge.config.external_target_lifecycle
    assert lifecycle is not None
    assert lifecycle.start.request.method == "PUT"
    assert lifecycle.start.request.query == {}
    assert lifecycle.start.request.body == {"challenge_code": "{{target_key}}"}
    assert lifecycle.stop.request.body == {"challenge_code": "{{target_key}}"}
    assert lifecycle.start.request.headers["Authorization"] == (
        "Bearer ${ENV:GATEWAY_TOKEN}"
    )
    assert lifecycle.start.request.headers["X-Organization"] == "fixture-org"


def test_benchmark_brief_compiles_platform_hint_contract(tmp_path: Path) -> None:
    contract = _contract(
        hint_path="/openapi/v1/challenges/hint",
        hint_challenge_id_field="unique_code",
        hint_response_text_field="hint",
        hint_max_requests=2,
    )
    compiled = compile_benchmark_brief(
        brief_path=_brief(tmp_path),
        contract=contract,
        provider_config=_provider(),
        target_scopes=("10.0.0.0/8",),
        output_dir=tmp_path / "compiled",
    )
    challenge = load_challenge(compiled.challenge_path)
    hint = challenge.config.hint
    assert hint is not None
    assert hint.request.url == (
        "${ENV:BENCHMARK_BASE_URL}/openapi/v1/challenges/hint"
    )
    assert hint.request.method == "GET"
    assert hint.request.query == {"unique_code": "{{challenge_id}}"}
    assert hint.request.body == {}
    assert hint.response_text_path == "hint"
    assert hint.max_hints == 2
