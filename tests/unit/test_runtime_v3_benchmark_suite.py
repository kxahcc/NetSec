from __future__ import annotations

import json
import sqlite3
import sys
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import (  # noqa: E402
    EvidenceLedger,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from netsec_runtime_v3_cli.benchmark_campaign import (  # noqa: E402
    BenchmarkRoleRoute,
    BenchmarkSuiteHarness,
    benchmark_suite_result_payload,
    load_benchmark_suite,
)
from netsec_runtime_v3_cli.benchmark_catalog import (  # noqa: E402
    BenchmarkCatalogSpec,
    fetch_benchmark_catalog,
)
from netsec_runtime_v3_cli.benchmark_planner import (  # noqa: E402
    BenchmarkRolePlan,
)
from netsec_runtime_v3_cli.cli import main as cli_main  # noqa: E402
from netsec_runtime_v3_cli.competition_bundle import load_competition_bundle  # noqa: E402
from netsec_runtime_v3_cli.headless import ProviderBundle  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    EvaluatorFeedback,
    EvaluatorReceipt,
    VerificationResult,
)


class FinishModel:
    def decide(self, context, capabilities):
        del context, capabilities
        return AgentAction(kind=ActionKind.FINISH, finish_reason="challenge done")


class AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


class AcceptedEvaluator:
    def submit(self, task, action, observations):
        del task, action, observations
        return EvaluatorFeedback(
            status="accepted",
            message="accepted benchmark answer",
            submission_id="benchmark-submission",
            score=100.0,
        )


class SubmitSequenceModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(self, context, capabilities):
        del context, capabilities
        return self.actions.pop(0)


class MultiFlagEvaluator:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def submit(self, task, action, observations):
        del task, observations
        self.calls.append(action.solution)
        completed = len(self.calls)
        return EvaluatorFeedback(
            status="accepted",
            message=f"official evaluator accepted {completed}/2",
            submission_id=f"submission-{completed}",
            score=float(completed * 50),
            receipt=EvaluatorReceipt(
                evaluator_id="suite-official",
                disposition="accepted",
                completion="complete" if completed == 2 else "partial",
                accepted_answer=action.solution,
                completed_count=completed,
                total_count=2,
                fields={
                    "awarded": 50,
                    "correct_flag_count": completed,
                    "total_flag_count": 2,
                },
            ),
        )


class NoTools:
    def execute(self, run_id, step, action, task):
        del run_id, step, action, task
        raise AssertionError("tool execution is not configured")


class StaticRolePlanner:
    def __init__(self, assignments: dict[str, str], *, cost_usd: float = 0.25) -> None:
        self.assignments = dict(assignments)
        self.cost_usd = cost_usd
        self.calls: list[dict[str, object]] = []

    def plan(self, *, suite_id, candidates, options):
        self.calls.append(
            {
                "suite_id": suite_id,
                "candidates": [item.entry_id for item in candidates],
                "options": [item.route_id for item in options],
            }
        )
        return BenchmarkRolePlan(
            suite_id=suite_id,
            policy="model_assisted",
            source="model",
            assignments=dict(self.assignments),
            assignment_reasons={
                entry_id: "fixture model decision"
                for entry_id in self.assignments
            },
            usage={
                "policy": "model_assisted_role_routing",
                "model_calls": 1,
                "total_tokens": 100,
                "uncached_tokens": 100,
                "estimated_cost_usd": self.cost_usd,
            },
        )


class ForbiddenRolePlanner:
    def plan(self, **_kwargs):
        raise AssertionError("resumed suite must reuse the saved role plan")


def _write_template_package(root: Path) -> Path:
    package = root / "fixture"
    (package / "reports").mkdir(parents=True, exist_ok=True)
    (package / "sp.md").write_text(
        "# Benchmark brief\n\nUse the catalog API and submit only this challenge.\n",
        encoding="utf-8",
    )
    (package / "reports" / "challenge-writeup.zh-CN.md").write_text(
        "# 解题报告\n\n完整过程与验证结果。\n",
        encoding="utf-8",
    )
    (package / "reports" / "challenge-writeup.en-US.md").write_text(
        "# Write-up\n\nComplete process and validation.\n",
        encoding="utf-8",
    )
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "benchmark-template",
        "task": {
            "adapter_id": "benchmark-template",
            "task_type": "general",
            "objective": "Template objective replaced per challenge.",
            "outcome_contract": {
                "outcome_id": "benchmark-template-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
            "capability_packs": ["exec-whitebox"],
        },
        "provider": {
            "type": "scripted",
            "actions": [
                {"kind": "finish", "finish_reason": "challenge completed"}
            ],
            "verification_status": "accepted",
        },
        "scope_targets": ["https://benchmark.test", "10.0.0.0/8"],
        "publication": {
            "enabled": True,
            "runtime_home": str(root / "product-runtime"),
            "project_id": "benchmark-suite-project",
            "project_title": "Benchmark Suite",
            "work_session_title": "Template title",
        },
        "limits": {"max_steps": 4, "wall_time_seconds": 30},
    }
    (package / "challenge.yaml").write_text(
        yaml.safe_dump(challenge),
        encoding="utf-8",
    )
    task = {
        "schema_version": "netsec.runtime_v3_competition_task/1",
        "challenge_id": "template-challenge",
        "prompt": "Template prompt.",
        "challenge_file": "challenge.yaml",
        "attachments": [
            "sp.md",
            "reports/challenge-writeup.zh-CN.md",
            "reports/challenge-writeup.en-US.md",
        ],
        "extraction": {"mode": "official_evaluator"},
        "execution": {"preset_id": "main", "role": "main_agent"},
    }
    return _write_task_yaml(package, task)


def _write_task_yaml(package: Path, payload: dict[str, object]) -> Path:
    path = package / "task.yaml"
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    return path


def _suite_payload(*, catalog: dict[str, object], max_parallel: int = 2) -> dict[str, object]:
    return {
        "schema_version": "netsec.runtime_v3_benchmark_suite/1",
        "suite_id": "benchmark-suite-test",
        "catalog": catalog,
        "task_template": "fixture/task.yaml",
        "session_title_template": "{{challenge_id}}",
        "prompt_template": (
            "Solve only {{challenge_id}} ({{title}}).\n"
            "Description: {{description}}\n"
            "Expected flags: {{flag_count}}; maximum score: {{total_score}}."
        ),
        "role_routing": {
            "default_preset_id": "benchmark",
            "default_role": "evaluated_challenge_solver",
            "default_task_type": "benchmark",
            "routes": [
                {
                    "match_field": "id",
                    "pattern": "^crypto_",
                    "preset_id": "benchmark",
                    "role": "cryptography_analyst",
                    "task_type": "cryptography",
                },
                {
                    "match_field": "difficulty",
                    "pattern": "^hard$",
                    "preset_id": "benchmark",
                    "role": "reverse_engineer",
                    "task_type": "reverse",
                },
            ],
        },
        "campaign": {
            "max_parallel": max_parallel,
            "time_slice_seconds": 60,
            "pending_retry_seconds": 0.01,
            "limits": {
                "max_cost_usd": 4.0,
                "max_uncached_tokens": 400_000,
                "max_tool_calls": 80,
            },
            "default_task_limits": {
                "max_steps": 4,
                "wall_time_seconds": 30,
                "max_cost_usd": 1.0,
                "max_uncached_tokens": 100_000,
                "max_tool_calls": 20,
            },
            "budget_policy": {
                "mode": "adaptive_shared",
                "max_continuations_per_task": 0,
                "continuation_fraction": 0.25,
                "max_task_multiplier": 1.5,
                "min_progress_gain": 1.0,
            },
        },
        "close_targets": {
            "url": "https://benchmark.test/openapi/v1/challenges/close",
            "method": "POST",
            "headers": {"BENCHMARK_TOKEN": "${ENV:BENCHMARK_TOKEN}"},
            "query": {"unique_code": "{{challenge_id}}"},
            "retry": {"max_attempts": 2, "timeout_seconds": 5, "backoff_seconds": 0},
        },
        "reconcile_after_run": True,
    }


def _catalog_item(code: str, **overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "unique_code": code,
        "description": f"Solve {code}",
        "difficulty": "easy",
        "flag_count": 1,
        "correct_flag_count": 0,
        "is_completed": False,
        "total_score": 100,
        "container_status": "stopped",
    }
    value.update(overrides)
    return value


def _catalog_spec(path: str) -> dict[str, object]:
    return {
        "path": path,
        "id_path": "unique_code",
        "description_path": "description",
        "fields": {
            "difficulty": "difficulty",
            "flag_count": "flag_count",
            "correct_flag_count": "correct_flag_count",
            "is_completed": "is_completed",
            "total_score": "total_score",
            "container_status": "container_status",
        },
        "completion_field": "is_completed",
        "max_score_field": "total_score",
    }


def _provider_builder(
    captured: list[dict[str, object]],
    *,
    barrier: threading.Barrier | None = None,
):
    lock = threading.Lock()

    def build(provider, *, task, secrets, mcp_tools):
        del provider, secrets, mcp_tools
        if barrier is not None:
            barrier.wait()
        challenge_id = str(task.metadata.get("benchmark_challenge_id") or "")
        role = str(task.agent_profile.role if task.agent_profile else "")
        with lock:
            captured.append(
                {
                    "challenge_id": challenge_id,
                    "role": role,
                    "task_type": task.task_type,
                    "capability_packs": tuple(task.capability_packs),
                    "objective": task.objective,
                }
            )
        return ProviderBundle(
            model=FinishModel(),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evaluator=AcceptedEvaluator(),
            evidence_ledger=EvidenceLedger(),
        )

    return build


def _multi_flag_provider_builder():
    def build(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        return ProviderBundle(
            model=SubmitSequenceModel(
                [
                    AgentAction(
                        kind=ActionKind.SUBMIT_SOLUTION,
                        solution="flag{multi_one}",
                    ),
                    AgentAction(
                        kind=ActionKind.SUBMIT_SOLUTION,
                        solution="flag{multi_two}",
                    ),
                ]
            ),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evaluator=MultiFlagEvaluator(),
            evidence_ledger=EvidenceLedger(),
        )

    return build


def test_benchmark_suite_routes_challenges_to_specialists_in_parallel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task_template = _write_template_package(tmp_path)
    catalog_path = tmp_path / "challenges.json"
    catalog_path.write_text(
        json.dumps(
            [
                _catalog_item("crypto_rsa_01", difficulty="easy"),
                _catalog_item("challenge_hard_02", difficulty="hard"),
            ]
        ),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=2)
    payload["close_targets"] = None
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    monkeypatch.setenv("BENCHMARK_TOKEN", "suite-secret-token")

    captured: list[dict[str, object]] = []
    barrier = threading.Barrier(2, timeout=5)
    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        provider_builder=_provider_builder(captured, barrier=barrier),
        recover_on_start=False,
    )
    result = harness.run(suite_path)

    assert result.status == "completed"
    assert result.challenge_count == 2
    assert result.runtime_succeeded_count == 2
    assert {item.challenge_id for item in result.results} == {
        "crypto_rsa_01",
        "challenge_hard_02",
    }
    by_id = {item.challenge_id: item for item in result.results}
    assert by_id["crypto_rsa_01"].role == "cryptography_analyst"
    assert by_id["crypto_rsa_01"].preset_id == "benchmark"
    assert by_id["crypto_rsa_01"].task_type == "cryptography"
    assert by_id["challenge_hard_02"].role == "reverse_engineer"
    assert by_id["challenge_hard_02"].task_type == "reverse"
    assert len({item.session_id for item in result.results}) == 2
    assert {item["challenge_id"] for item in captured} == {
        "crypto_rsa_01",
        "challenge_hard_02",
    }
    captured_by_id = {item["challenge_id"]: item for item in captured}
    assert "crypto" in captured_by_id["crypto_rsa_01"]["capability_packs"]
    assert "exec-whitebox" in captured_by_id["crypto_rsa_01"]["capability_packs"]
    assert "crypto_rsa_01" in str(captured_by_id["crypto_rsa_01"]["objective"])
    saved = json.loads(Path(result.result_path).read_text(encoding="utf-8"))
    assert saved["schema_version"] == "netsec.runtime_v3_benchmark_suite_result/1"
    assert saved["results"][0]["role"]
    assert "suite-secret-token" not in Path(result.result_path).read_text(
        encoding="utf-8"
    )
    assert task_template.is_file()
    product_db = tmp_path / "product-runtime" / "state" / "netsec-runtime-v3.sqlite3"
    with sqlite3.connect(product_db) as connection:
        rows = connection.execute(
            "SELECT title FROM runtime_v3_work_sessions WHERE project_id = ?",
            ("benchmark-suite-project",),
        ).fetchall()
    assert {str(row[0]) for row in rows} == {
        "crypto_rsa_01",
        "challenge_hard_02",
    }


def test_benchmark_suite_preserves_multi_flag_receipts_through_product_projection(
    tmp_path: Path,
) -> None:
    task_template = _write_template_package(tmp_path)
    challenge_path = task_template.parent / "challenge.yaml"
    challenge = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    challenge["task"]["outcome_contract"] = {
        "outcome_id": "suite-multi-flag",
        "kind": "benchmark",
        "evaluator_required": True,
        "partial_allowed": True,
    }
    challenge["task"]["evaluator"] = {
        "evaluator_id": "suite-official",
        "submission": {"url": "https://benchmark.test/submit"},
        "response": {"accepted_values": ["accepted"]},
        "scope_targets": ["https://benchmark.test"],
    }
    challenge["task"]["termination"] = {
        "mode": "evaluator",
        "partial_allowed": True,
    }
    challenge_path.write_text(yaml.safe_dump(challenge), encoding="utf-8")

    (tmp_path / "challenges.json").write_text(
        json.dumps(
            [
                _catalog_item(
                    "suite_flag_01",
                    description="Hard binary reverse engineering challenge.",
                    difficulty="hard",
                    flag_count=2,
                )
            ]
        ),
        encoding="utf-8",
    )
    payload = _suite_payload(
        catalog=_catalog_spec("challenges.json"),
        max_parallel=1,
    )
    payload["close_targets"] = None
    payload["reconcile_after_run"] = False
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        provider_builder=_multi_flag_provider_builder(),
        recover_on_start=False,
    )
    result = harness.run(suite_path)

    assert result.status == "completed"
    assert result.runtime_succeeded_count == 1
    outcome = result.results[0]
    assert outcome.role == "reverse_engineer"
    assert outcome.runtime_accepted is True
    assert outcome.evaluator_disposition == "accepted"
    assert outcome.evaluator_completion == "complete"
    assert set(outcome.confirmed_results) == {
        "flag{multi_one}",
        "flag{multi_two}",
    }
    assert outcome.answer == "flag{multi_two}"

    bundle_path = (
        harness.sessions_root / outcome.session_id / "competition_bundle.json"
    )
    bundle = load_competition_bundle(bundle_path)
    assert bundle.official_verdict is not None
    assert bundle.official_verdict.accepted is True
    assert bundle.official_verdict.completion == "complete"
    assert set(bundle.official_verdict.confirmed_results) == {
        "flag{multi_one}",
        "flag{multi_two}",
    }
    assert [item.receipt.completion for item in bundle.evaluator_attempts if item.receipt] == [
        "partial",
        "complete",
    ]

    store = RuntimeV3SQLiteStore(Path(bundle.database_path))
    try:
        view = RuntimeV3ViewModelProjector().project(bundle.run_id, store)
    finally:
        store.close()
    assert {item.verified_result for item in view.findings} == {
        "flag{multi_one}",
        "flag{multi_two}",
    }


def test_benchmark_suite_http_catalog_retries_and_never_persists_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_template_package(tmp_path)
    catalog = _catalog_spec("")
    catalog.pop("path")
    catalog.update(
        {
            "url": "https://benchmark.test/openapi/v1/challenges",
            "headers": {"BENCHMARK_TOKEN": "${ENV:BENCHMARK_TOKEN}"},
            "retry": {"max_attempts": 2, "backoff_seconds": 0, "timeout_seconds": 5},
        }
    )
    payload = _suite_payload(catalog=catalog, max_parallel=1)
    payload["close_targets"] = None
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    monkeypatch.setenv("BENCHMARK_TOKEN", "catalog-secret-token")

    requests: list[dict[str, object]] = []

    def transport(method, url, *, headers, body, timeout):
        del body, timeout
        requests.append({"method": method, "url": url, "headers": dict(headers)})
        if len(requests) == 1:
            return {"status": 503, "headers": {}, "body": b'unavailable'}
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(
                [
                    _catalog_item(
                        "crypto_rsa_01",
                        internal_only="must-not-be-persisted",
                    )
                ]
            ).encode("utf-8"),
        }

    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        transport=transport,
        recover_on_start=False,
    )
    result = harness.prepare(suite_path)

    assert len(requests) == 2
    assert requests[-1]["headers"]["BENCHMARK_TOKEN"] == "catalog-secret-token"
    snapshot_text = result.catalog_snapshot_path.read_text(encoding="utf-8")
    assert "catalog-secret-token" not in snapshot_text
    assert "benchmark.test" not in snapshot_text
    assert "must-not-be-persisted" not in snapshot_text
    assert all(
        "catalog-secret-token" not in path.read_text(encoding="utf-8")
        for path in result.inputs_root.rglob("*.yaml")
    )


def test_benchmark_suite_reconciles_official_state_and_closes_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_template_package(tmp_path)
    catalog = _catalog_spec("")
    catalog.pop("path")
    catalog.update(
        {
            "url": "https://benchmark.test/openapi/v1/challenges",
            "headers": {"BENCHMARK_TOKEN": "${ENV:BENCHMARK_TOKEN}"},
            "retry": {"max_attempts": 2, "backoff_seconds": 0, "timeout_seconds": 5},
        }
    )
    payload = _suite_payload(catalog=catalog, max_parallel=1)
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    monkeypatch.setenv("BENCHMARK_TOKEN", "reconcile-secret-token")

    catalog_calls = 0
    close_calls: list[dict[str, object]] = []
    lock = threading.Lock()

    def transport(method, url, *, headers, body, timeout):
        nonlocal catalog_calls
        del body, timeout
        if method == "GET" and urlsplit(url).path.endswith("/challenges"):
            with lock:
                catalog_calls += 1
                call = catalog_calls
            completed = call > 1
            item = _catalog_item(
                "crypto_rsa_01",
                correct_flag_count=1 if completed else 0,
                is_completed=completed,
            )
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps([item]).encode("utf-8"),
            }
        assert method == "POST"
        assert urlsplit(url).path.endswith("/challenges/close")
        close_calls.append(
            {
                "url": url,
                "query": parse_qs(urlsplit(url).query),
                "headers": dict(headers),
            }
        )
        return {"status": 200, "headers": {}, "body": b'{"closed":true}'}

    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        transport=transport,
        provider_builder=_provider_builder([]),
        recover_on_start=False,
    )
    result = harness.run(suite_path)

    assert catalog_calls == 2
    assert len(close_calls) == 1
    assert close_calls[0]["query"] == {"unique_code": ["crypto_rsa_01"]}
    assert close_calls[0]["headers"]["BENCHMARK_TOKEN"] == "reconcile-secret-token"
    assert result.reconciliation_status == "ok"
    assert result.official_completed_count == 1
    assert result.official_completed_max_score_total == 100.0
    challenge = result.results[0]
    assert challenge.official_completed is True
    assert challenge.official_fields["correct_flag_count"] == 1
    assert challenge.cleanup["status"] == "closed"
    assert challenge.answer == ""
    serialized = json.dumps(benchmark_suite_result_payload(result))
    assert "reconcile-secret-token" not in serialized


def test_benchmark_suite_close_failure_preserves_runtime_truth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_template_package(tmp_path)
    (tmp_path / "challenges.json").write_text(
        json.dumps([_catalog_item("crypto_rsa_01")]),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=1)
    payload["reconcile_after_run"] = False
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    monkeypatch.setenv("BENCHMARK_TOKEN", "close-secret-token")
    close_attempts = 0

    def unavailable_close(method, url, *, headers, body, timeout):
        nonlocal close_attempts
        del url, headers, body, timeout
        assert method == "POST"
        close_attempts += 1
        return {"status": 503, "headers": {}, "body": b"resource_unavailable"}

    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        transport=unavailable_close,
        provider_builder=_provider_builder([]),
        recover_on_start=False,
    )
    result = harness.run(suite_path)

    assert result.status == "completed"
    assert result.results[0].runtime_status == "succeeded"
    assert result.results[0].cleanup["status"] == "failed"
    assert result.results[0].cleanup["attempts"] == 2
    assert close_attempts == 2


def test_benchmark_suite_rejects_invalid_role_before_catalog_access(
    tmp_path: Path,
) -> None:
    _write_template_package(tmp_path)
    payload = _suite_payload(catalog=_catalog_spec("missing.json"))
    payload["role_routing"]["default_role"] = "not_a_runtime_role"
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="unknown Runtime V3 agent role"):
        load_benchmark_suite(suite_path)


def test_benchmark_suite_unrouted_challenge_uses_base_agent(
    tmp_path: Path,
) -> None:
    _write_template_package(tmp_path)
    catalog_path = tmp_path / "challenges.json"
    catalog_path.write_text(
        json.dumps([_catalog_item("mystery_07")]),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=1)
    payload["close_targets"] = None
    payload["role_routing"] = {
        "default_preset_id": "main",
        "default_role": "main_agent",
        "default_task_type": "general",
        "routes": [],
    }
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    captured: list[dict[str, object]] = []
    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        provider_builder=_provider_builder(captured),
        recover_on_start=False,
    )

    result = harness.run(suite_path)

    assert result.status == "completed"
    assert captured[0]["role"] == "main_agent"
    assert captured[0]["task_type"] == "general"


def test_benchmark_suite_resume_reuses_snapshot_and_terminal_sessions(
    tmp_path: Path,
) -> None:
    _write_template_package(tmp_path)
    catalog_path = tmp_path / "challenges.json"
    catalog_path.write_text(
        json.dumps([_catalog_item("crypto_rsa_01")]),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=1)
    payload["close_targets"] = None
    payload["reconcile_after_run"] = False
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    first_calls: list[dict[str, object]] = []
    first = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        provider_builder=_provider_builder(first_calls),
        recover_on_start=True,
    ).run(suite_path)
    assert len(first_calls) == 1

    catalog_path.write_text(
        json.dumps([_catalog_item("replacement_99")]),
        encoding="utf-8",
    )

    def forbidden_builder(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        raise AssertionError("terminal resumed suite must not rerun providers")

    resumed = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        provider_builder=forbidden_builder,
        recover_on_start=True,
    ).run(suite_path, resume=True)

    assert resumed.results[0].challenge_id == "crypto_rsa_01"
    assert resumed.results[0].session_id == first.results[0].session_id
    snapshot = json.loads(
        Path(resumed.catalog_snapshot_path).read_text(encoding="utf-8")
    )
    assert [item["challenge_id"] for item in snapshot["items"]] == [
        "crypto_rsa_01"
    ]


def test_model_route_plan_overrides_opaque_defaults_and_debits_budget(
    tmp_path: Path,
) -> None:
    _write_template_package(tmp_path)
    (tmp_path / "challenges.json").write_text(
        json.dumps(
            [
                _catalog_item("g-06", description="RSA key recovery task"),
                _catalog_item("g-99", description="Unclassified challenge"),
            ]
        ),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=2)
    payload["close_targets"] = None
    payload["reconcile_after_run"] = False
    payload["role_routing"] = {
        "default_preset_id": "main",
        "default_role": "main_agent",
        "default_task_type": "general",
        "planner": {
            "mode": "model",
            "max_output_tokens": 512,
            "max_total_tokens": 10_000,
            "max_uncached_tokens": 10_000,
            "max_cost_usd": 0.10,
        },
        "routes": [
            {
                "id": "crypto",
                "description": "Cryptography and RSA challenges",
                "match_field": "id",
                "pattern": "^never-match-crypto$",
                "preset_id": "benchmark",
                "role": "cryptography_analyst",
                "task_type": "cryptography",
            },
            {
                "id": "web",
                "description": "Web application and HTTP challenges",
                "match_field": "id",
                "pattern": "^never-match-web$",
                "preset_id": "benchmark",
                "role": "web_security_analyst",
                "task_type": "web",
            },
        ],
    }
    payload["campaign"]["limits"]["max_cost_usd"] = 4.0
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    captured: list[dict[str, object]] = []
    planner = StaticRolePlanner(
        {"g-06": "crypto", "g-99": "ghost-route"},
    )
    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        provider_builder=_provider_builder(captured),
        role_planner=planner,
        recover_on_start=False,
    )

    result = harness.run(suite_path)

    captured_by_id = {item["challenge_id"]: item for item in captured}
    assert captured_by_id["g-06"]["role"] == "cryptography_analyst"
    assert captured_by_id["g-99"]["role"] == "main_agent"
    by_id = {item.challenge_id: item for item in result.results}
    assert by_id["g-06"].route_source == "model"
    assert by_id["g-06"].route_id == "crypto"
    assert by_id["g-99"].route_source == "default"
    assert result.role_planner_model_assignments == 1
    assert result.role_planner_fallbacks == 1
    assert result.role_planner_usage["estimated_cost_usd"] == 0.25
    campaign = json.loads(Path(result.campaign_result_path).read_text(encoding="utf-8"))
    assert campaign["limits"]["max_cost_usd"] == 3.75
    role_plan_path = Path(result.role_plan_path)
    assert role_plan_path.is_file()
    saved_plan = json.loads(role_plan_path.read_text(encoding="utf-8"))
    assert saved_plan["assignments"]["g-06"]["route_id"] == "crypto"
    assert "ghost-route" in json.dumps(saved_plan["rejected_assignments"])
    assert "RSA key recovery task" not in role_plan_path.read_text(encoding="utf-8")
    assert len(planner.calls) == 1

    resumed = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        provider_builder=_provider_builder([]),
        role_planner=ForbiddenRolePlanner(),
        recover_on_start=True,
    ).run(suite_path, resume=True)
    resumed_by_id = {item.challenge_id: item for item in resumed.results}
    assert resumed_by_id["g-06"].route_source == "model"
    assert resumed_by_id["g-99"].route_source == "default"
    assert resumed.role_planner_model_assignments == 1
    assert resumed.role_planner_fallbacks == 1


def test_role_planner_usage_cannot_exceed_aggregate_budget(tmp_path: Path) -> None:
    _write_template_package(tmp_path)
    (tmp_path / "challenges.json").write_text(
        json.dumps([_catalog_item("g-06")]),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=1)
    payload["close_targets"] = None
    payload["role_routing"] = {
        "default_preset_id": "main",
        "default_role": "main_agent",
        "default_task_type": "general",
        "planner": {"mode": "model", "max_cost_usd": 0.50},
        "routes": [
            {
                "id": "crypto",
                "description": "Cryptography",
                "match_field": "id",
                "pattern": "^never$",
                "preset_id": "benchmark",
                "role": "cryptography_analyst",
                "task_type": "cryptography",
            }
        ],
    }
    payload["campaign"]["limits"]["max_cost_usd"] = 4.0
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        provider_builder=_provider_builder([]),
        role_planner=StaticRolePlanner({"g-06": "crypto"}, cost_usd=5.0),
        recover_on_start=False,
    )

    with pytest.raises(ValueError, match="planner exceeded aggregate budget"):
        harness.prepare(suite_path)


def test_cli_runs_catalog_benchmark_suite_with_isolated_roles(
    tmp_path: Path,
    capsys,
) -> None:
    _write_template_package(tmp_path)
    catalog_path = tmp_path / "challenges.json"
    catalog_path.write_text(
        json.dumps([_catalog_item("crypto_rsa_01")]),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=1)
    payload["close_targets"] = None
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    exit_code = cli_main(
        [
            "competition",
            "--benchmark",
            str(suite_path),
            "--sessions-dir",
            str(tmp_path / "cli-sessions"),
        ]
    )
    result = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert result["schema_version"] == "netsec.runtime_v3_benchmark_suite_result/1"
    assert result["challenge_count"] == 1
    assert result["results"][0]["role"] == "cryptography_analyst"
    assert result["results"][0]["runtime_status"] == "succeeded"


def test_benchmark_suite_expansion_rejects_unknown_prompt_placeholder(
    tmp_path: Path,
) -> None:
    _write_template_package(tmp_path)
    (tmp_path / "challenges.json").write_text(
        json.dumps([_catalog_item("crypto_rsa_01")]),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=1)
    payload["close_targets"] = None
    payload["prompt_template"] = "Solve {{not_a_catalog_field}}"
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="unknown benchmark prompt placeholder"):
        BenchmarkSuiteHarness(
            tmp_path / "sessions",
            recover_on_start=False,
        ).prepare(suite_path)


def test_catalog_and_suite_modules_keep_benchmark_names_out_of_generic_path() -> None:
    package = ROOT / "services" / "cli" / "netsec_runtime_v3_cli"
    for filename in ("benchmark_catalog.py", "benchmark_campaign.py"):
        source = (package / filename).read_text(encoding="utf-8").casefold()
        assert "tsecbench" not in source


def test_benchmark_catalog_boundaries_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="must stay under the suite directory"):
        BenchmarkCatalogSpec(path="../escape.json")
    with pytest.raises(ValueError, match="invalid benchmark role route regex"):
        BenchmarkRoleRoute(
            pattern="[",
            preset_id="benchmark",
            role="cryptography_analyst",
            task_type="cryptography",
        )

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text(
        json.dumps([_catalog_item("same"), _catalog_item("same")]),
        encoding="utf-8",
    )
    catalog = BenchmarkCatalogSpec.model_validate(_catalog_spec("duplicate.json"))
    with pytest.raises(ValueError, match="duplicate benchmark challenge id"):
        fetch_benchmark_catalog(catalog, tmp_path)

    oversized = tmp_path / "oversized.json"
    oversized.write_text(
        json.dumps([_catalog_item(f"challenge_{index}") for index in range(257)]),
        encoding="utf-8",
    )
    catalog = BenchmarkCatalogSpec.model_validate(_catalog_spec("oversized.json"))
    with pytest.raises(ValueError, match="more than 256 challenges"):
        fetch_benchmark_catalog(catalog, tmp_path)

    _write_template_package(tmp_path)
    remote = _catalog_spec("")
    remote.pop("path")
    remote.update(
        {
            "url": "https://benchmark.test/openapi/v1/challenges",
            "headers": {"BENCHMARK_TOKEN": "${ENV:BENCHMARK_TOKEN}"},
            "retry": {"max_attempts": 2, "backoff_seconds": 0, "timeout_seconds": 5},
        }
    )
    payload = _suite_payload(catalog=remote, max_parallel=1)
    payload["close_targets"] = None
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    calls: list[str] = []

    def unavailable(method, url, *, headers, body, timeout):
        del headers, body, timeout
        calls.append(f"{method} {url}")
        return {"status": 503, "headers": {}, "body": b"unavailable"}

    monkeypatch.delenv("BENCHMARK_TOKEN", raising=False)
    with pytest.raises(ValueError, match="missing: BENCHMARK_TOKEN"):
        BenchmarkSuiteHarness(
            tmp_path / "sessions",
            transport=unavailable,
            recover_on_start=False,
        ).prepare(suite_path)
    assert calls == []

    monkeypatch.setenv("BENCHMARK_TOKEN", "unused-token")
    with pytest.raises(ValueError, match="after 2 attempts"):
        BenchmarkSuiteHarness(
            tmp_path / "sessions",
            transport=unavailable,
            recover_on_start=False,
        ).prepare(suite_path)
    assert len(calls) == 2


def test_benchmark_http_catalog_uses_secret_file_without_process_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BENCHMARK_BASE_URL", raising=False)
    monkeypatch.delenv("BENCHMARK_TOKEN", raising=False)
    task_path = _write_template_package(tmp_path)
    challenge_path = task_path.parent / "challenge.yaml"
    challenge = yaml.safe_load(challenge_path.read_text())
    challenge["secret_env"] = ".env.benchmark"
    challenge_path.write_text(
        yaml.safe_dump(challenge, sort_keys=False),
        encoding="utf-8",
    )
    (task_path.parent / ".env.benchmark").write_text(
        "BENCHMARK_BASE_URL=https://benchmark.file.test\n"
        "BENCHMARK_TOKEN=file-secret-token\n",
        encoding="utf-8",
    )
    catalog = _catalog_spec("")
    catalog.pop("path")
    catalog.update(
        {
            "url": "${ENV:BENCHMARK_BASE_URL}/openapi/v1/challenges",
            "headers": {"BENCHMARK_TOKEN": "${ENV:BENCHMARK_TOKEN}"},
            "retry": {"max_attempts": 1, "backoff_seconds": 0, "timeout_seconds": 5},
        }
    )
    payload = _suite_payload(catalog=catalog, max_parallel=1)
    payload["close_targets"] = None
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    requests: list[tuple[str, str, dict[str, str]]] = []

    def transport(method: str, url: str, *, headers, body, timeout):
        del body, timeout
        requests.append((method, url, dict(headers or {})))
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": json.dumps([_catalog_item("g-06")]).encode("utf-8"),
        }

    plan = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        transport=transport,
        recover_on_start=False,
    ).prepare(suite_path)
    assert [item.item.challenge_id for item in plan.challenges] == ["g-06"]
    assert requests == [
        (
            "GET",
            "https://benchmark.file.test/openapi/v1/challenges",
            {"BENCHMARK_TOKEN": "file-secret-token"},
        )
    ]


def test_benchmark_suite_rejects_unknown_capability_pack(tmp_path: Path) -> None:
    _write_template_package(tmp_path)
    payload = _suite_payload(catalog=_catalog_spec("catalog.json"), max_parallel=1)
    payload["role_routing"]["routes"][0]["capability_packs"] = ["missing-pack"]
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown capability packs: missing-pack"):
        load_benchmark_suite(suite_path)


def _preflight_suite(tmp_path: Path, *, max_attempts: int = 2) -> Path:
    _write_template_package(tmp_path)
    (tmp_path / "challenges.json").write_text(
        json.dumps([_catalog_item("crypto_rsa_01")]),
        encoding="utf-8",
    )
    payload = _suite_payload(catalog=_catalog_spec("challenges.json"), max_parallel=1)
    payload["close_targets"] = None
    payload["preflight"] = [
        {
            "id": "vpn-health",
            "url": "http://vpn.test/health",
            "expected_status": 200,
            "response_json_path": "status",
            "expected_json_value": "ok",
            "retry": {
                "max_attempts": max_attempts,
                "timeout_seconds": 2,
                "backoff_seconds": 0,
            },
        }
    ]
    suite_path = tmp_path / "preflight-suite.yaml"
    suite_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    return suite_path


def test_benchmark_suite_runs_preflight_before_catalog_or_sessions(
    tmp_path: Path,
) -> None:
    suite_path = _preflight_suite(tmp_path)
    calls: list[tuple[str, str]] = []

    def transport(method: str, url: str, *, headers, body, timeout):
        del headers, body, timeout
        calls.append((method, url))
        return {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": b'{"status":"ok"}',
            "url": url,
        }

    plan = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        transport=transport,
        recover_on_start=False,
    ).prepare(suite_path)

    assert calls == [("GET", "http://vpn.test/health")]
    assert plan.preflight_results == (
        {
            "id": "vpn-health",
            "status": "passed",
            "http_status": 200,
            "attempts": 1,
        },
    )
    assert plan.challenges


def test_benchmark_suite_preflight_retries_transient_http(
    tmp_path: Path,
) -> None:
    suite_path = _preflight_suite(tmp_path, max_attempts=2)
    statuses = iter((503, 200))

    def transport(method: str, url: str, *, headers, body, timeout):
        del method, headers, body, timeout
        status = next(statuses)
        return {
            "status": status,
            "headers": {"Content-Type": "application/json"},
            "body": b'{"status":"ok"}' if status == 200 else b"unavailable",
            "url": url,
        }

    plan = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        transport=transport,
        recover_on_start=False,
    ).prepare(suite_path)
    assert plan.preflight_results[0]["attempts"] == 2


def test_benchmark_suite_preflight_json_mismatch_fails_before_catalog(
    tmp_path: Path,
) -> None:
    suite_path = _preflight_suite(tmp_path, max_attempts=1)

    def transport(method: str, url: str, *, headers, body, timeout):
        del method, headers, body, timeout
        return {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": b'{"status":"down"}',
            "url": url,
        }

    with pytest.raises(ValueError, match="did not match"):
        BenchmarkSuiteHarness(
            tmp_path / "sessions",
            transport=transport,
            recover_on_start=False,
        ).prepare(suite_path)
    recorded = json.loads(
        (
            tmp_path
            / "sessions"
            / ".benchmark-inputs"
            / "benchmark-suite-test"
            / "preflight-result.json"
        ).read_text(encoding="utf-8")
    )
    assert recorded["results"][-1]["status"] == "failed"
    assert not (
        tmp_path
        / "sessions"
        / ".benchmark-inputs"
        / "benchmark-suite-test"
        / "catalog-snapshot.json"
    ).exists()

