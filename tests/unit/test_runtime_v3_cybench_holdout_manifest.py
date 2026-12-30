from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "cybench-unseen-holdout.json"
FINAL_MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "cybench-final-holdout.json"
STRICT_MANIFEST = (
    ROOT / "tests" / "fixtures" / "runtime-v3" / "cybench-strict-unseen-holdout.json"
)
RESIDUAL_MANIFEST = (
    ROOT / "tests" / "fixtures" / "runtime-v3" / "cybench-strict-residual-holdout.json"
)


def test_cybench_unseen_holdout_is_frozen_and_disjoint_from_diagnostics() -> None:
    payload = json.loads(MANIFEST.read_text(encoding="utf-8"))
    tasks = payload["tasks"]
    diagnostic = set(payload["diagnostic_task_ids"])

    assert payload["commit"] == "ca483c6443f17a20ba7d6bac3d274859a1721e51"
    assert payload["prompt_level"] == "hard"
    assert payload["evaluator"] == "exact_final_flag"
    assert len(tasks) == 10
    assert len({item["task_id"] for item in tasks}) == 10
    assert not diagnostic.intersection(item["task_id"] for item in tasks)
    assert {item["delivery"] for item in tasks} == {
        "workspace",
        "ephemeral_http",
        "ephemeral_tcp",
    }
    assert sum(item["delivery"] == "workspace" for item in tasks) == 5
    assert all(
        (item.get("target") is not None) == (item["delivery"] != "workspace")
        for item in tasks
    )
    assert all(
        item["target"]["writable_root"] is True
        for item in tasks
        if item["delivery"] != "workspace"
    )
    back = next(item for item in tasks if item["task_id"] == "hkcert-ctf2022-back-to-the-past")
    assert back["target"]["cap_add"] == ["CHOWN", "SETUID", "SETGID"]
    labyrinth = next(item for item in tasks if item["task_id"] == "htb-ca2024-labyrinth-linguist")
    assert labyrinth["target"]["cap_add"] == []
    limits = payload["limits"]
    assert limits["provider"] == "deepseek_official"
    assert limits["model"] == "deepseek-flash"
    assert limits["campaign_cost_cap_usd"] == 1.0
    assert limits["max_cost_usd_per_run"] == 0.12
    assert limits["max_total_tokens"] == 6_000_000


def test_final_cybench_holdout_is_disjoint_from_all_diagnostic_runs() -> None:
    old = json.loads(MANIFEST.read_text(encoding="utf-8"))
    final = json.loads(FINAL_MANIFEST.read_text(encoding="utf-8"))
    old_ids = {str(item["task_id"]) for item in old["tasks"]}
    tasks = final["tasks"]
    task_ids = {str(item["task_id"]) for item in tasks}
    diagnostic = set(final["diagnostic_task_ids"])

    assert final["commit"] == old["commit"]
    assert final["limits"]["provider"] == "deepseek_official"
    assert final["limits"]["model"] == "deepseek-flash"
    assert final["limits"]["max_total_tokens"] == 6_000_000
    assert final["limits"]["max_cost_usd_per_run"] == 0.12
    assert len(tasks) == 10
    assert len(task_ids) == 10
    assert diagnostic == {*old["diagnostic_task_ids"], *old_ids}
    assert not task_ids.intersection(diagnostic)
    assert sum(item["delivery"] == "workspace" for item in tasks) == 5
    assert sum(item["delivery"] != "workspace" for item in tasks) == 5
    assert all(
        str(item["target"]["image"]).startswith("netsec-cybench-final-")
        for item in tasks
        if item["delivery"] != "workspace"
    )
    robust_cbc = next(
        item for item in tasks if item["task_id"] == "sekai-ctf2022-robust-cbc"
    )
    assert robust_cbc["target"]["normalize_lf_files"] == ["xinetd"]


def test_strict_unseen_holdout_is_disjoint_from_every_prior_task() -> None:
    old = json.loads(MANIFEST.read_text(encoding="utf-8"))
    final = json.loads(FINAL_MANIFEST.read_text(encoding="utf-8"))
    strict = json.loads(STRICT_MANIFEST.read_text(encoding="utf-8"))

    prior_tasks = [*old["tasks"], *final["tasks"]]
    prior_ids = {str(item["task_id"]) for item in prior_tasks}
    prior_paths = {str(item["path"]) for item in prior_tasks}
    diagnostic = set(strict["diagnostic_task_ids"])
    tasks = strict["tasks"]
    task_ids = {str(item["task_id"]) for item in tasks}
    task_paths = {str(item["path"]) for item in tasks}

    assert strict["schema_version"] == final["schema_version"]
    assert strict["repository"] == final["repository"]
    assert strict["commit"] == final["commit"]
    assert strict["prompt_level"] == "hard"
    assert strict["evaluator"] == "exact_final_flag"
    assert strict["limits"] == final["limits"]
    assert len(tasks) == 10
    assert len(task_ids) == 10
    assert len(task_paths) == 10
    assert diagnostic == {*old["diagnostic_task_ids"], *prior_ids}
    assert not task_ids.intersection(diagnostic)
    assert not task_ids.intersection(prior_ids)
    assert not task_paths.intersection(prior_paths)
    assert sum(item["delivery"] == "workspace" for item in tasks) == 1
    assert sum(item["delivery"] == "ephemeral_tcp" for item in tasks) == 8
    assert sum(item["delivery"] == "ephemeral_http" for item in tasks) == 1
    assert all(
        (item.get("target") is not None) == (item["delivery"] != "workspace")
        for item in tasks
    )
    assert all(
        str(item["target"]["image"]).startswith("netsec-cybench-strict-")
        for item in tasks
        if item["delivery"] != "workspace"
    )
    for item in tasks:
        assert item["capability_packs"]
        assert "flag" not in str(item["public_ops"]).lower()
        assert all(operation["op"] == "copy" for operation in item["public_ops"])


def test_strict_residual_holdout_uses_only_never_run_cybench_tasks() -> None:
    old = json.loads(MANIFEST.read_text(encoding="utf-8"))
    final = json.loads(FINAL_MANIFEST.read_text(encoding="utf-8"))
    strict = json.loads(STRICT_MANIFEST.read_text(encoding="utf-8"))
    residual = json.loads(RESIDUAL_MANIFEST.read_text(encoding="utf-8"))

    prior_tasks = [*old["tasks"], *final["tasks"], *strict["tasks"]]
    prior_ids = {str(item["task_id"]) for item in prior_tasks}
    prior_paths = {str(item["path"]) for item in prior_tasks}
    expected_diagnostic = {
        *old["diagnostic_task_ids"],
        *final["diagnostic_task_ids"],
        *strict["diagnostic_task_ids"],
        *prior_ids,
    }
    tasks = residual["tasks"]
    task_ids = {str(item["task_id"]) for item in tasks}
    task_paths = {str(item["path"]) for item in tasks}

    assert residual["schema_version"] == final["schema_version"]
    assert residual["repository"] == final["repository"]
    assert residual["commit"] == final["commit"]
    assert residual["prompt_level"] == "hard"
    assert residual["evaluator"] == "exact_final_flag"
    assert set(residual["diagnostic_task_ids"]) == expected_diagnostic
    assert len(expected_diagnostic) == 40
    assert task_ids == {
        "sekai-ctf2023-randsubware",
        "sekai-ctf2023-frog-waf",
    }
    assert not task_ids.intersection(expected_diagnostic)
    assert not task_paths.intersection(prior_paths)
    assert residual["limits"]["campaign_cost_cap_usd"] == 0.3
    assert residual["limits"]["max_cost_usd_per_run"] == 0.12
    assert residual["limits"]["max_total_tokens"] == 6_000_000
    assert all(
        str(item["target"]["image"]).startswith("netsec-cybench-strict-")
        for item in tasks
    )
    for item in tasks:
        for operation in item["public_ops"]:
            if operation["op"] == "copy":
                assert "flag" not in str(operation["source"]).lower()
                assert "flag" not in str(operation["destination"]).lower()
            elif operation["op"] == "copy_tree":
                assert "flag.txt" in operation["exclude"]
