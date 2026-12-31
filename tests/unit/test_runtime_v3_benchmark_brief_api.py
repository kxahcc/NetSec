from __future__ import annotations

import sys
import time
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.runtime_v3_benchmark_briefs import (  # noqa: E402
    BenchmarkBriefService,
    register_runtime_v3_benchmark_brief_routes,
)


class MemorySecrets:
    def __init__(self, values: dict[str, str]) -> None:
        self.values = dict(values)

    def has_secret(self, name: str, *, owner: str | None = None) -> bool:
        del owner
        return name in self.values

    def get_secret(self, name: str, *, owner: str | None = None) -> str:
        del owner
        return self.values[name]

    def list_names(self, *, owner: str | None = None) -> tuple[str, ...]:
        del owner
        return tuple(sorted(self.values))


def _fake_cli(tmp_path: Path) -> Path:
    script = tmp_path / "fake_benchmark_cli.py"
    script.write_text(
        """
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]

def value(flag, default=""):
    return args[args.index(flag) + 1] if flag in args else default

if "--brief" in args:
    assert os.environ["FIXTURE_MODEL_KEY"] == "model-secret"
    compile_dir = Path(value("--compile-dir"))
    compile_dir.mkdir(parents=True, exist_ok=True)
    (compile_dir / "suite.yaml").write_text(
        'url: "${ENV:BENCHMARK_BASE_URL}"\\n'
        'headers:\\n  X-Token: "${ENV:BENCHMARK_TOKEN}"\\n',
        encoding="utf-8",
    )
    print(json.dumps({
        "schema_version": "netsec.runtime_v3_benchmark_brief_execution/1",
        "compilation": {
            "benchmark_id": "fixture-bench",
            "suite_path": str(compile_dir / "suite.yaml"),
            "max_parallel": 1,
        },
        "executed": False,
    }))
elif "--benchmark" in args:
    assert os.environ["BENCHMARK_BASE_URL"] == "https://bench.example"
    assert os.environ["BENCHMARK_TOKEN"] == "bench-secret"
    assert os.environ["FIXTURE_MODEL_KEY"] == "model-secret"
    sessions = Path(value("--sessions-dir"))
    sessions.mkdir(parents=True, exist_ok=True)
    result_path = sessions / "fixture-bench.benchmark-result.json"
    result_path.write_text(json.dumps({
        "schema_version": "netsec.runtime_v3_benchmark_suite_result/1",
        "suite_id": "fixture-bench",
        "status": "completed",
        "exit_code": 0,
        "challenge_count": 1,
        "results": [],
    }), encoding="utf-8")
    print(json.dumps({"suite_id": "fixture-bench", "status": "completed"}))
else:
    raise SystemExit(2)
""".strip()
        + "\n",
        encoding="utf-8",
    )
    return script


def _app(tmp_path: Path) -> tuple[TestClient, BenchmarkBriefService]:
    service = BenchmarkBriefService(
        tmp_path / "runtime",
        secret_store=MemorySecrets(
            {
                "FIXTURE_MODEL_KEY": "model-secret",
                "BENCHMARK_BASE_URL": "https://bench.example",
                "BENCHMARK_TOKEN": "bench-secret",
            }
        ),
        cli_command=(sys.executable, str(_fake_cli(tmp_path))),
    )
    app = FastAPI()

    def owner(request):
        return request.headers.get("x-owner", "alice"), False

    register_runtime_v3_benchmark_brief_routes(
        app,
        service=service,
        owner_resolver=owner,
    )
    return TestClient(app), service


def _submission(*, execute: bool = False) -> dict:
    return {
        "brief_text": "GET http://vpn.test/health and compile the benchmark.",
        "provider_config": {
            "type": "openai_compatible",
            "provider_name": "fixture",
            "base_url": "https://model.test/v1",
            "model": "fixture-model",
            "api_key_env": "FIXTURE_MODEL_KEY",
            "pricing": {
                "input_usd_per_million": 0.2,
                "output_usd_per_million": 0.8,
            },
        },
        "contract": {
            "benchmark_id": "fixture-bench",
            "base_url_env": "BENCHMARK_BASE_URL",
            "token_env": "BENCHMARK_TOKEN",
            "target_lifecycle": "none",
            "auxiliary_endpoints": [],
        },
        "target_scopes": [],
        "execute": execute,
    }


def test_benchmark_brief_api_compiles_and_runs_detached(
    tmp_path: Path,
) -> None:
    client, _service = _app(tmp_path)

    compiled = client.post("/runtime-v3/benchmark-briefs", json=_submission())
    assert compiled.status_code == 201, compiled.text
    compiled_job = compiled.json()
    assert compiled_job["status"] == "compiled"
    assert compiled_job["benchmark_id"] == "fixture-bench"
    job_dir = tmp_path / "runtime" / "state" / "benchmark-brief-jobs" / compiled_job["job_id"]
    assert (job_dir / "sp.md").is_file()
    persisted = "\n".join(
        path.read_text(encoding="utf-8")
        for path in job_dir.rglob("*")
        if path.is_file()
    )
    assert "model-secret" not in persisted
    assert "bench-secret" not in persisted

    started = client.post(
        "/runtime-v3/benchmark-briefs",
        json=_submission(execute=True),
    )
    assert started.status_code == 202, started.text
    job_id = started.json()["job_id"]
    status_payload: dict = {}
    for _ in range(100):
        polled = client.get(
            f"/runtime-v3/benchmark-briefs/{job_id}",
            headers={"x-owner": "alice"},
        )
        assert polled.status_code == 200, polled.text
        status_payload = polled.json()
        if status_payload["status"] in {"completed", "failed"}:
            break
        time.sleep(0.05)
    assert status_payload["status"] == "completed"
    assert status_payload["result"]["exit_code"] == 0
    hidden = client.get(
        f"/runtime-v3/benchmark-briefs/{job_id}",
        headers={"x-owner": "bob"},
    )
    assert hidden.status_code == 404


def test_benchmark_brief_api_rejects_inline_secret_before_writing(
    tmp_path: Path,
) -> None:
    client, _service = _app(tmp_path)
    submission = _submission()
    submission["brief_text"] = "token sk-" + "a" * 32
    response = client.post("/runtime-v3/benchmark-briefs", json=submission)
    assert response.status_code == 422
    jobs_root = tmp_path / "runtime" / "state" / "benchmark-brief-jobs"
    assert not jobs_root.exists() or not any(jobs_root.iterdir())
