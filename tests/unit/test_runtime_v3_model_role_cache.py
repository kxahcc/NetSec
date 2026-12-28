from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import runtime_v3_model_roles as roles  # noqa: E402


def test_role_catalog_discovers_project_root_once_across_repeated_reads(
    monkeypatch,
) -> None:
    roles._configured_domain_agent_path_value.cache_clear()
    roles._cached_role_definitions.cache_clear()
    roles._cached_role_names.cache_clear()
    monkeypatch.delenv("NETSEC_RUNTIME_V3_DOMAIN_AGENT_CONFIG", raising=False)
    original = roles.discover_project_root
    calls = 0

    def counting_discovery(anchor=None):
        nonlocal calls
        calls += 1
        return original(anchor)

    monkeypatch.setattr(roles, "discover_project_root", counting_discovery)
    try:
        for _ in range(20):
            assert roles.runtime_v3_model_role_definitions()
            assert roles.is_runtime_v3_model_role("main_agent") is True
        assert calls == 1
    finally:
        roles._configured_domain_agent_path_value.cache_clear()
        roles._cached_role_definitions.cache_clear()
        roles._cached_role_names.cache_clear()
