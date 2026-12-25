from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "cybench-unseen-holdout.json"
FINAL_MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "cybench-final-holdout.json"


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
