"""Guard for the retired compatibility re-exports.

``netsec_control_plane.app`` used to carry an explicit block re-exporting 17
private helpers from ``app_helpers``, left behind when the wildcard import was
removed. Its own comment said the intent was to migrate callers one module at a
time; that migration is done, so the block is gone. Re-adding any of these names
here would silently restore the old habit of importing a helper from whichever
module happened to leak it.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

RETIRED_REEXPORTS = (
    "_attack_chain_assignments",
    "_auto_forced_skill_refs",
    "_build_stage1_correlations",
    "_cve_candidates_from_mcp_payload",
    "_engagement_run_analytics_payload",
    "_find_reusable_action_request",
    "_flow_has_gate",
    "_load_module_index_profile",
    "_mcp_offline_alternative_warnings",
    "_merge_browser_session_headers",
    "_normalize_external_mcp_tool_arguments",
    "_observed_path_module",
    "_record_zap_scan_exchange",
    "_search_agent_knowledge",
    "_stale_skill_reference_warnings",
    "_validate_external_mcp_tool_arguments",
    "_validation_plan_for_finding",
)


def test_app_no_longer_re_exports_app_helpers_privates() -> None:
    import netsec_control_plane.app as app

    still_exposed = sorted(name for name in RETIRED_REEXPORTS if hasattr(app, name))

    assert not still_exposed, f"app re-exports retired helpers again: {still_exposed}"


def test_every_retired_name_is_importable_from_its_real_module() -> None:
    """The names must remain reachable where they are defined -- retiring the
    re-export must not have removed the capability itself."""

    import netsec_control_plane.app_helpers as helpers

    missing = sorted(name for name in RETIRED_REEXPORTS if not hasattr(helpers, name))

    assert not missing, f"helpers no longer exist: {missing}"
