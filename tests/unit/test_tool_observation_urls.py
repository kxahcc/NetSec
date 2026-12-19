"""Tool observations must survive the bounded event summary."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _observed_urls_from_tool_output,
)


def test_relative_module_links_are_resolved_and_kept() -> None:
    links = [
        "vulnerabilities/brute/",
        "vulnerabilities/exec/",
        "vulnerabilities/fi/.?page=include.php",
        "vulnerabilities/upload/",
        "vulnerabilities/xss_d/",
    ]
    summary = "\n".join(f'href="{link}"' for link in links)
    observed = _observed_urls_from_tool_output(
        {
            "summary": summary,
            "command": ["bash", "-lc", "curl http://app.test:8080/index.php"],
        },
        {"reason": "enumerate authenticated links"},
    )

    assert "http://app.test:8080/vulnerabilities/brute/" in observed
    assert "http://app.test:8080/vulnerabilities/exec/" in observed
    assert "http://app.test:8080/vulnerabilities/fi/?page=include.php" in observed
    assert "http://app.test:8080/vulnerabilities/upload/" in observed
    assert "http://app.test:8080/vulnerabilities/xss_d/" in observed
