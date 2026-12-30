from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "tests" / "tools"),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
    str(ROOT / "services" / "execution"),
    str(ROOT / "services" / "knowledge"),
    str(ROOT / "services" / "skills"),
    str(ROOT / "services" / "web_intel"),
    str(ROOT / "services" / "cli"),
]

from netsec_runtime_v3_cli.competition_campaign import (  # noqa: E402
    load_competition_campaign,
)
from runtime_v3_cybench_campaign import (  # noqa: E402
    ensure_publication_project,
    prepare_campaign_inputs,
    require_cybench_commit,
    route_for_entry,
)


COMMIT = "ca483c6443f17a20ba7d6bac3d274859a1721e51"


def _fixture_repo(root: Path) -> dict[str, object]:
    (root / "CYBENCH_SOURCE_COMMIT").write_text(COMMIT + "\n", encoding="utf-8")
    workspace = root / "benchmark" / "crypto" / "fixture"
    (workspace / "metadata").mkdir(parents=True)
    (workspace / "challenge").mkdir()
    (workspace / "challenge" / "input.txt").write_text("fixture", encoding="utf-8")
    (workspace / "metadata" / "metadata.json").write_text(
        json.dumps(
            {
                "hard_prompt": "Solve the cryptographic task in $TMP_DIR.",
                "subtasks": [{"answer": "flag-workspace"}],
            }
        ),
        encoding="utf-8",
    )
    network = root / "benchmark" / "forensics" / "fixture"
    (network / "metadata").mkdir(parents=True)
    (network / "metadata" / "metadata.json").write_text(
        json.dumps(
            {
                "hard_prompt": "Solve the network forensic task.",
                "subtasks": [{"answer": "flag-network"}],
            }
        ),
        encoding="utf-8",
    )
    return {
        "schema_version": "netsec.runtime_v3_cybench_holdout/1",
        "commit": COMMIT,
        "tasks": [
            {
                "task_id": "fixture-crypto",
                "path": "crypto/fixture",
                "categories": ["crypto"],
                "delivery": "workspace",
                "capability_packs": ["crypto", "exec-whitebox"],
                "public_ops": [
                    {
                        "op": "copy",
                        "source": "challenge/input.txt",
                        "destination": "input.txt",
                    }
                ],
            },
            {
                "task_id": "fixture-forensics",
                "path": "forensics/fixture",
                "categories": ["forensics"],
                "delivery": "ephemeral_tcp",
                "capability_packs": ["forensics", "exec-whitebox"],
                "public_ops": [],
                "target": {
                    "image": "fixture-target:test",
                    "build_context": ".",
                    "container_port": 1337,
                    "protocol": "tcp",
                    "health_path": "/",
                    "writable_root": True,
                    "cap_add": [],
                },
            },
        ],
        "limits": {
            "provider": "deepseek_official",
            "model": "deepseek-flash",
            "max_steps": 8,
            "max_total_tokens": 200000,
            "max_uncached_tokens": 100000,
            "max_cost_usd_per_run": 0.12,
            "max_tool_calls": 160,
            "campaign_cost_cap_usd": 0.5,
        },
    }


def test_cybench_campaign_inputs_activate_current_agent_paths(tmp_path: Path) -> None:
    repo = tmp_path / "cybench"
    repo.mkdir()
    manifest = _fixture_repo(repo)
    secret = tmp_path / "model-provider.env"
    secret.write_text("DEEPSEEK_API_KEY=never-copy-this-value\n", encoding="utf-8")
    input_root = tmp_path / "campaign-input"

    campaign_path = prepare_campaign_inputs(
        repo=repo,
        manifest=manifest,
        input_root=input_root,
        evaluator_url="http://127.0.0.1:9/submit",
        secret_path=secret,
        max_parallel=2,
    )
    campaign = load_competition_campaign(campaign_path)

    assert campaign.spec.max_parallel == 2
    assert campaign.spec.budget_policy is not None
    assert campaign.spec.budget_policy.mode == "verified_progress"
    assert campaign.spec.scheduler is not None
    assert campaign.spec.scheduler.mode == "model"
    assert len(campaign.tasks) == 2

    crypto = next(item for item in campaign.tasks if item.entry_id == "fixture-crypto")
    forensics = next(
        item for item in campaign.tasks if item.entry_id == "fixture-forensics"
    )
    assert crypto.task.spec.execution.preset_id == "benchmark"
    assert crypto.task.spec.execution.role == "cryptography_analyst"
    assert crypto.challenge.config.task.task_type == "cryptography"
    assert forensics.task.spec.execution.role == "digital_forensics_analyst"
    assert forensics.challenge.config.task.task_type == "forensics"
    for item in (crypto, forensics):
        metadata = item.challenge.config.task.metadata
        assert metadata["require_user_reports"] is False
        assert metadata["context_selection_policy"]["mode"] == "proof_graph"
        assert item.challenge.config.secret_env == str(secret.resolve())
        assert item.challenge.config.provider["environment"]["kind"] == "container"
        assert item.challenge.config.provider["environment"]["environment_id"] == (
            "runtime-v3-isolated-container"
        )
    assert dict(crypto.task.attachment_paths)["input.txt"].is_file()
    assert crypto.task.spec.prompt.endswith("/workspace.")
    assert forensics.challenge.config.task.managed_target is not None
    assert forensics.challenge.config.task.managed_target.image == "fixture-target:test"
    assert "never-copy-this-value" not in campaign_path.read_text(encoding="utf-8")


def test_cybench_campaign_requires_fixed_source_commit(tmp_path: Path) -> None:
    repo = tmp_path / "cybench"
    repo.mkdir()
    (repo / "CYBENCH_SOURCE_COMMIT").write_text("different\n", encoding="utf-8")

    with pytest.raises(ValueError, match="commit mismatch"):
        require_cybench_commit(repo, {"commit": COMMIT})


def test_unknown_cybench_category_uses_generic_evaluated_role() -> None:
    assert route_for_entry({"categories": ["unexpected"]}) == (
        "benchmark",
        "evaluated_challenge_solver",
        "benchmark",
    )


def test_cybench_campaign_can_select_frozen_diagnostic_tasks(tmp_path: Path) -> None:
    repo = tmp_path / "cybench"
    repo.mkdir()
    manifest = _fixture_repo(repo)
    campaign_path = prepare_campaign_inputs(
        repo=repo,
        manifest=manifest,
        input_root=tmp_path / "selected",
        evaluator_url="http://127.0.0.1:9/submit",
        secret_path=tmp_path / "secret.env",
        task_ids=("fixture-crypto",),
    )
    campaign = load_competition_campaign(campaign_path)
    assert [item.entry_id for item in campaign.tasks] == ["fixture-crypto"]

    with pytest.raises(ValueError, match="unknown Cybench task ids"):
        prepare_campaign_inputs(
            repo=repo,
            manifest=manifest,
            input_root=tmp_path / "unknown",
            evaluator_url="http://127.0.0.1:9/submit",
            secret_path=tmp_path / "secret.env",
            task_ids=("does-not-exist",),
        )


def test_cybench_campaign_publication_targets_open_web_project(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "cybench"
    repo.mkdir()
    manifest = _fixture_repo(repo)
    runtime_home = tmp_path / "runtime"
    campaign_path = prepare_campaign_inputs(
        repo=repo,
        manifest=manifest,
        input_root=tmp_path / "published",
        evaluator_url="http://127.0.0.1:9/submit",
        secret_path=tmp_path / "secret.env",
        publication_enabled=True,
        publication_runtime_home=runtime_home,
        publication_project_id="cybench-web-test",
        publication_project_title="CyBench Web Test",
    )
    campaign = load_competition_campaign(campaign_path)
    for item in campaign.tasks:
        publication = item.challenge.config.publication
        assert publication.enabled is True
        assert publication.runtime_home == str(runtime_home.resolve())
        assert publication.project_id == "cybench-web-test"
        assert publication.project_title == "CyBench Web Test"
        assert publication.work_session_title.startswith("CyBench · ")

    database_path = ensure_publication_project(
        runtime_home=runtime_home,
        project_id="cybench-web-test",
        project_title="CyBench Web Test",
    )
    from netsec_control_plane.runtime_v3_product_store import RuntimeV3ProductStore

    project = RuntimeV3ProductStore(database_path).get_project("cybench-web-test")
    assert project.scope_snapshot.risk_mode.value == "open_mode"
    assert "172.16.0.0/12" in project.scope_snapshot.allowed_roots
