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
    BenchmarkBriefContract,
    compile_benchmark_brief,
    compiled_brief_payload,
    plan_benchmark_brief_contract,
)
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
    assert suite.spec.campaign.provider_recovery.enabled is True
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
    assert "operator brief text" in messages[1]["content"]
