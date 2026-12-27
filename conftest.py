"""Root pytest bootstrap.

This file intentionally lives at the repository root: pytest loads root
conftest hooks before test collection and basetemp setup. Keeping it here makes
``--basetemp=.tmp/pytest`` work in clean CI checkouts without a committed
``.tmp`` directory.
"""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parent


def ensure_pytest_temp_dirs(root: Path | None = None) -> Path:
    """Create the ignored pytest basetemp before clean checkouts collect tests."""

    root_path = (root or ROOT).resolve()
    basetemp = root_path / ".tmp" / "pytest"
    cache = root_path / ".tmp" / "pytest-cache"
    basetemp.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    return basetemp


def _absolute_basetemp(value: str) -> str:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = ROOT / path
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


def pytest_configure(config: object) -> None:
    ensure_pytest_temp_dirs()
    option = getattr(config, "option", None)
    basetemp = getattr(option, "basetemp", None) if option is not None else None
    if isinstance(basetemp, str) and basetemp:
        setattr(option, "basetemp", _absolute_basetemp(basetemp))


ensure_pytest_temp_dirs()
