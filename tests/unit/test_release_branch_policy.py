from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts.sync_release_branch import (
    RELEASE_ROUTES,
    apply_sync,
    plan_sync,
    select_routes,
)


ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.documentation_only


def _git(root: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def _repo_with_remote(tmp_path: Path) -> tuple[Path, Path]:
    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "main", str(work)], check=True, capture_output=True)
    _git(work, "config", "user.name", "Release Test")
    _git(work, "config", "user.email", "release-test@example.invalid")
    _git(work, "remote", "add", "origin", str(origin))
    (work / "README.md").write_text("base\n", encoding="utf-8")
    _git(work, "add", "README.md")
    _git(work, "commit", "-m", "base")
    _git(work, "push", "-u", "origin", "main")
    return origin, work


def test_release_branch_map_preserves_development_sources() -> None:
    routes = {route.version: route for route in RELEASE_ROUTES}
    assert set(routes) == {"v2", "v2.5", "v3"}
    assert routes["v2"].source == "dev/v2-development"
    assert routes["v2"].target == "release/v2"
    assert routes["v2.5"].source == "phase-r/v2"
    assert routes["v2.5"].target == "release/v2.5"
    assert routes["v3"].source == "feat/runtime-v3-capability-expansion"
    assert routes["v3"].target == "release/v3"
    assert routes["v3"].updates_main is True
    assert [route.version for route in select_routes(["all"])] == ["v2", "v2.5", "v3"]
    with pytest.raises(ValueError, match="unknown release versions"):
        select_routes(["v4"])


def test_release_sync_dry_run_and_apply_fast_forward_only(tmp_path: Path) -> None:
    origin, work = _repo_with_remote(tmp_path)
    _git(work, "switch", "-c", "release/v2")
    _git(work, "push", "-u", "origin", "release/v2")
    _git(work, "switch", "-c", "dev/v2-development")
    (work / "v2.txt").write_text("v2\n", encoding="utf-8")
    _git(work, "add", "v2.txt")
    _git(work, "commit", "-m", "v2 change")
    _git(work, "push", "-u", "origin", "dev/v2-development")
    _git(work, "switch", "main")

    before = plan_sync(work, remote="origin", versions=["v2"])
    assert len(before) == 1
    assert before[0].action == "fast_forward"
    assert _git(origin, "rev-parse", "refs/heads/release/v2") != _git(
        origin, "rev-parse", "refs/heads/dev/v2-development"
    )

    apply_sync(work, before, remote="origin")
    assert _git(origin, "rev-parse", "refs/heads/release/v2") == _git(
        origin, "rev-parse", "refs/heads/dev/v2-development"
    )
    after = plan_sync(work, remote="origin", versions=["v2"])
    assert after[0].action == "up_to_date"


def test_release_sync_refuses_diverged_release_branch(tmp_path: Path) -> None:
    _origin, work = _repo_with_remote(tmp_path)
    _git(work, "switch", "-c", "release/v3")
    _git(work, "push", "-u", "origin", "release/v3")
    (work / "release-only.txt").write_text("release\n", encoding="utf-8")
    _git(work, "add", "release-only.txt")
    _git(work, "commit", "-m", "release-only commit")
    _git(work, "push")
    _git(work, "switch", "-c", "feat/runtime-v3-capability-expansion", "main")
    (work / "feature.txt").write_text("feature\n", encoding="utf-8")
    _git(work, "add", "feature.txt")
    _git(work, "commit", "-m", "feature commit")
    _git(work, "push", "-u", "origin", "feat/runtime-v3-capability-expansion")
    _git(work, "switch", "main")

    plans = plan_sync(work, remote="origin", versions=["v3"])
    assert {plan.target for plan in plans} == {"release/v3", "main"}
    actions = {plan.target: plan.action for plan in plans}
    assert actions["release/v3"] == "blocked"
    assert actions["main"] == "fast_forward"
    with pytest.raises(RuntimeError, match="not an ancestor"):
        apply_sync(work, plans, remote="origin")


def test_release_governance_assets_are_present() -> None:
    guide = (ROOT / "docs" / "how-to" / "release-and-versioning.md").read_text(
        encoding="utf-8"
    )
    workflow = (
        ROOT / ".github" / "workflows" / "runtime-v3-release-gate.yml"
    ).read_text(encoding="utf-8")
    docs_workflow = (
        ROOT / ".github" / "workflows" / "docs-quality.yml"
    ).read_text(encoding="utf-8")
    assert "release/v1" in guide
    assert "release/v2.5" in guide
    assert "scripts/sync_release_branch.py" in guide
    assert "main" in guide
    assert "v3.0.0" in guide
    assert "V3.1" in guide
    assert "不可移动" in guide
    assert "release_regression_gate.py" in workflow
    assert "holdout_gate.py" in workflow
    assert "build_runtime_v3_distributions.py" in workflow
    assert "build_portable_bundle.py" in workflow
    assert "release-wheel-venv" in workflow
    assert '"$VENV/bin/netsec" doctor --home' in workflow
    assert '"$VENV/bin/netsec" serve --check --home' in workflow
    assert 'import os' in workflow
    assert 'Path(os.environ["GITHUB_WORKSPACE"]) / "artifacts/final-release"' in workflow
    assert 'evidence = Path("artifacts/final-release")' not in workflow
    assert "release/v3" in workflow
    assert "v*" in workflow
    assert "workflow_dispatch" in workflow
    assert "paths-ignore:" in workflow
    for documentation_path in (
        "docs/**",
        "README.md",
        "README.en.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "AGENTS.md",
        ".github/ISSUE_TEMPLATE/**",
        ".github/PULL_REQUEST_TEMPLATE.md",
    ):
        assert f'"{documentation_path}"' in workflow
    assert "Documentation quality" in docs_workflow
    assert "paths:" in docs_workflow
    assert "test_docs_layout.py" in docs_workflow
    assert "test_release_branch_policy.py" in docs_workflow
    assert "release_regression_gate.py" not in docs_workflow
    assert "holdout_gate.py" not in docs_workflow
    assert "playwright" not in docs_workflow.casefold()
