"""The retired V2 execution kernel must remain physically absent."""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_legacy_execution_kernel_package_is_physically_absent() -> None:
    assert not (
        ROOT / "services" / "control_plane" / "netsec_agent_framework"
    ).exists()
    assert not (ROOT / "agent" / "core").exists()
    assert not (ROOT / "agent" / "integrations").exists()


def test_product_python_does_not_import_retired_v2_execution_modules() -> None:
    forbidden = (
        "netsec_agent_framework",
        "netsec_v2_contracts",
        "agent.core",
        "agent.integrations",
    )
    offenders: list[tuple[str, str]] = []
    for root in (
        ROOT / "agent",
        ROOT / "services",
        ROOT / "packages",
    ):
        for path in root.rglob("*.py"):
            if any(part in {"__pycache__", ".venv", "node_modules"} for part in path.parts):
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for token in forbidden:
                if f"import {token}" in text or f"from {token}" in text:
                    offenders.append((str(path.relative_to(ROOT)), token))
    assert offenders == []
