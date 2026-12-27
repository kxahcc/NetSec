from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_root_conftest_creates_pytest_basetemp_for_clean_checkout(tmp_path: Path) -> None:
    repo = tmp_path / "clean-repo"
    tests = repo / "tests"
    tests.mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\n"
        'addopts = "--basetemp=.tmp/pytest --import-mode=importlib"\n'
        'cache_dir = ".tmp/pytest-cache"\n',
        encoding="utf-8",
    )
    shutil.copy2(ROOT / "conftest.py", repo / "conftest.py")
    (tests / "test_smoke.py").write_text(
        "def test_tmp_path(tmp_path):\n"
        "    assert tmp_path.is_dir()\n",
        encoding="utf-8",
    )
    env = os.environ.copy()
    env.pop("PYTEST_ADDOPTS", None)

    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert (repo / ".tmp" / "pytest").is_dir()
    assert (repo / ".tmp" / "pytest-cache").is_dir()
