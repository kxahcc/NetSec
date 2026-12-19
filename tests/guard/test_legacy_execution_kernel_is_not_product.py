"""The retired execution-kernel spike must not return as a second runtime."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

import netsec_agent_framework as package  # noqa: E402


def test_legacy_execution_kernel_source_is_physically_absent() -> None:
    assert not (
        ROOT / "services" / "control_plane" / "netsec_agent_framework" / "execution_kernel.py"
    ).exists()


def test_legacy_execution_kernel_symbols_are_not_exported() -> None:
    for name in (
        "ExecutionKernelState",
        "ReportWriter",
        "ProviderReportWriter",
        "build_provider_report_writer",
        "compile_execution_kernel",
        "default_csrf_state_change_arguments",
    ):
        assert not hasattr(package, name), name


def test_product_python_does_not_import_the_legacy_execution_kernel() -> None:
    offenders: list[str] = []
    for root in (
        ROOT / "agent",
        ROOT / "services" / "control_plane",
        ROOT / "services" / "web_intel",
        ROOT / "services" / "knowledge",
        ROOT / "services" / "skills",
    ):
        for path in root.rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "execution_kernel" in text:
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []
