"""Golden smoke test: create_app must keep its full route surface.

This is the cheap safety net used while C-6e migrates closures out of
``create_app``.  Any migration that accidentally drops or renames a route is
caught here in a few seconds instead of surfacing in a full regression run.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane import InMemoryControlPlaneStore, create_app


# Guards and hooks also register three "missing id" 400 handlers
# (PUT /hooks, /schedules, /notifications/rules).  The count moves whenever a
# product route is added (endpoint-coverage/report-export/subagent-fanout were
# added after this guard was written), so it is a drift alarm, not a contract.
# F80 added the form-login action (`/engagements/{id}/web-login:attempt`): a new
# product capability, so the drift alarm moves with it.
# The obligation ledger projection (`/engagements/{id}/obligations`) was added
# when the disposal view became the ledger, and the alarm was left behind: this
# test was red on HEAD from that commit on, unseen because only related subsets
# were run.  Moving an alarm is a deliberate act, which is the whole point of it.
# Three product routes have been added since the last move, and one of them was missed at
# the time (the console's entry redirect, added with the deep-link fix), which is exactly
# what this alarm is for: cancelling and restoring a project are two, the redirect is one.
# The fourth is the mapping agent's own prioritisation write
# (`/engagements/{id}/stage1/prioritisation:record`, C.46) -- moved here deliberately, so the
# alarm keeps its meaning instead of being read as "the count is whatever it is now".
# The fifth is the run-history read the compressed transcript can be asked back for
# (`/engagements/{id}/agent-history`, added with `run_history_search`).  It was not moved
# with it: the alarm was red on HEAD from that commit on, and stayed unseen for the same
# reason as the third one -- only related subsets were run.
# The sixth is the platform's own gap writer (`/engagements/{id}/obligations:record-gap`,
# C.114): the narrow door that lets the platform record a *named gap* for an obligation it
# cannot drive to a model verdict, while still refusing to write a conclusion.  It was not
# moved with it either, so the alarm was red on HEAD from that commit on -- verified
# 2026-09-20 by re-running this test with the day's changes stashed.
# Five product routes were added after that move: the two memory diagnostics
# (`/system/memory` and `/system/memory:trim`), the Host run-agent sync endpoint,
# and the two mission report reads.  They are deliberate capabilities, so the
# alarm moves with them rather than staying red on a healthy route surface.
# Two read/write splits followed: execution-envelope load became an explicit
# POST, and the MCP resource catalog gained an audited POST beside its GET.
# The persistent Host target session added its state read plus the checkpoint
# and completion writes.  Those are product capabilities, so the alarm moves
# with them instead of staying red on the live route surface.
# The retired hard-coded capability-probe route was removed. This is an
# intentional reduction: target actions are model-authored and terminal Host
# completion performs no platform-side probe.
# Runtime V3 is the sole execution surface. The compatibility facade and all
# legacy Graph/Host/agent-runtime execution routes have been physically deleted.
# Production-readiness R6 adds the run-bound artifact content download. It is a
# deliberate V3 product capability backed by digest readback and tenant checks,
# so the route drift alarm moves with it. The cursor-reconnect SSE projection is
# the second deliberate Phase 6 capability.
# Runtime V3-only cutover removed the 13 legacy attack-chain/action-governance
# endpoints; this remains a closed snapshot so any new product route is explicit.
# One deliberate product route was added for the Runtime V3 engagement catalog
# (`/runtime-v3/engagements/{id}/catalog`), derived from installed packs,
# Roles, environment profiles and adapters.  The drift alarm advances by one;
# the route surface is also asserted directly in the V3 API contract tests.
# Product Phase 2 adds the owner/admin-authorized controlled task-package
# upload (`/runtime-v3/engagements/{id}/packages:upload`). It installs inert,
# bounded archives under the configured package root and never executes package
# content. The dedicated API/security tests assert that contract, so the closed
# route snapshot advances by one.
# The V3 role-model catalog endpoint (`/model-provider/v3-roles`) is a
# deliberate product capability: it exposes the V3 core + domain roles and
# their resolved profiles to Settings without reviving the V2 role list.
# R2 adds one included product router for project/WorkSession/read-model APIs.
# Its individual endpoints and authorization boundaries are asserted by
# test_runtime_v3_product_api.py, so the included-router drift alarm advances
# once for the new product surface.
# Pre-R4 V2 retirement deletes the stage-gate, subagent-profile, playbook,
# passive-discovery and probe-spec route families (14 route entries). These
# were V2 workflow entrypoints, not V3 capabilities; their replacements are
# the declarative Runtime V3 presets/domain-agent catalog, WorkSession run
# lifecycle and capability-pack execution path.
_EXPECTED_ROUTE_COUNT = 335

# A representative subset of critical route paths.  If one of these disappears
# the count assertion usually fires first, but explicit paths make a failure
# self-documenting.
_CRITICAL_PATHS = (
    "/health",
    "/engagements",
    "/knowledge:search",
    "/evidence-learning:lookup",
    "/model-provider/v3-roles",
    "/runtime-v3/runs",
    "/runtime-v3/engagements/{engagement_id}/runs",
    "/runtime-v3/runs/{run_id}",
    "/runtime-v3/runs/{run_id}:pause",
    "/runtime-v3/runs/{run_id}:resume",
    "/runtime-v3/runs/{run_id}:cancel",
    "/runtime-v3/runs/{run_id}/timeline",
    "/runtime-v3/runs/{run_id}/evidence",
    "/runtime-v3/runs/{run_id}/artifacts/{artifact_id}",
    "/runtime-v3/runs/{run_id}/stream",
    "/runtime-v3/engagements/{engagement_id}/packages:upload",
    "/engagements/{engagement_id}/mcp-connectors/{server_id}/resources",
    "/engagements/{engagement_id}/mcp-connectors/{server_id}/resources:list",
    # F80: the only way a login wall gets a session the crawler can reuse.
    "/engagements/{engagement_id}/web-login:attempt",
    # The disposal view's one source: the recorded obligation ledger.
    "/engagements/{engagement_id}/obligations",
    # The project-level stop and its way back.
    "/engagements/{engagement_id}/lifecycle:cancel",
    "/engagements/{engagement_id}/lifecycle:restore",
    # The platform's own gap writer: never a conclusion, always a named gap.
    "/engagements/{engagement_id}/obligations:record-gap",
)


def test_create_app_exposes_full_route_surface() -> None:
    app = create_app(store=InMemoryControlPlaneStore())
    paths = {getattr(route, "path", "") for route in app.routes}
    assert len(app.routes) == _EXPECTED_ROUTE_COUNT, (
        f"route count drifted: expected {_EXPECTED_ROUTE_COUNT}, got {len(app.routes)}"
    )
    missing = [path for path in _CRITICAL_PATHS if path not in paths]
    assert not missing, f"critical routes disappeared: {missing}"
    assert not any(path.startswith("/engagements/") and "agent-runtime" in path for path in paths)
    assert not any(path.startswith("/engagements/") and "host-runs" in path for path in paths)
    assert not any(path.startswith("/engagements/") and "agent-framework" in path for path in paths)
    assert not any(path.startswith("/runtime-v3/compat/") for path in paths)
    assert not any(
        path == "/runtime-v3/engagements/{engagement_id}/host-runs/{run_id}"
        for path in paths
    )
    assert not any(path.endswith(":run-capability-probes") for path in paths)
    assert not {
        "/playbooks",
        "/playbooks/{playbook_id}/runs",
        "/subagent-profiles",
        "/subagent-profiles/{profile_id}",
        "/engagements/{engagement_id}/stage-gates",
        "/engagements/{engagement_id}/stage-gates/{stage}",
        "/engagements/{engagement_id}/stage-gates:evaluate",
        "/engagements/{engagement_id}/passive-discovery:run",
        "/web-intel/passive-discovery/tools",
        "/probe-specs",
        "/probe-specs:candidates",
        "/probe-specs:candidates/{candidate_id}:approve",
        "/probe-specs:candidates/{candidate_id}:reject",
    } & paths
