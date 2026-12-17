#!/usr/bin/env python3
"""Static ownership audit for Host and report runtime boundaries."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "netsec.runtime_ownership_audit/1"
OWNERSHIP_SCHEMA = "netsec.runtime_ownership/1"
DEFAULT_MANIFEST = Path("docs/gates/runtime-ownership.json")


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _source_files(root: Path) -> list[Path]:
    return sorted(
        path
        for pattern in ("services/**/*.py", "tests/fixtures/netsec_legacy_v2_runtime/**/*.py")
        for path in root.glob(pattern)
        if path.is_file() and "__pycache__" not in path.parts
    )


def _defines_symbol(text: str, symbol: str) -> bool:
    escaped = re.escape(symbol)
    return bool(
        re.search(rf"(?m)^\s*(?:class|def)\s+{escaped}\b", text)
        or re.search(rf"(?m)^\s*{escaped}\s*=", text)
    )


def evaluate_runtime_ownership(
    manifest: Mapping[str, Any],
    *,
    root: Path,
) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    if str(manifest.get("schema_version") or "") != OWNERSHIP_SCHEMA:
        failures.append({"kind": "ownership_schema_mismatch"})
    owners = manifest.get("owners")
    owners = owners if isinstance(owners, Mapping) else {}
    if not owners:
        failures.append({"kind": "owners_missing"})
    for role, raw in owners.items():
        row = dict(raw) if isinstance(raw, Mapping) else {}
        modules = [
            str(item)
            for item in row.get("modules") or ([row.get("module")] if row.get("module") else [])
            if str(item).strip()
        ]
        symbols = [str(item) for item in row.get("symbols") or () if str(item).strip()]
        if not modules or not symbols:
            failures.append({"kind": "owner_incomplete", "role": str(role)})
            continue
        for module in modules:
            path = root / module
            if not path.exists():
                failures.append({"kind": "owner_module_missing", "role": str(role), "module": module})
                continue
            text = path.read_text(encoding="utf-8")
            for symbol in symbols:
                if not _defines_symbol(text, symbol):
                    failures.append(
                        {
                            "kind": "owner_symbol_missing",
                            "role": str(role),
                            "module": module,
                            "symbol": symbol,
                        }
                    )

    sources = {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in _source_files(root)
    }
    exact_definitions = {
        "build_canonical_domain_ledger": "services/agent-framework/netsec_agent_framework/domain_ledger.py",
        "build_host_report_snapshot": "tests/fixtures/netsec_legacy_v2_runtime/host_report_snapshot.py",
        "validate_host_target_state_transition": "services/api/netsec_control_plane/host_target_state_contract.py",
    }
    for symbol, owner in exact_definitions.items():
        definitions = [
            module
            for module, text in sources.items()
            if re.search(rf"(?m)^\s*def\s+{re.escape(symbol)}\b", text)
        ]
        if definitions != [owner]:
            failures.append(
                {
                    "kind": "canonical_symbol_definition_conflict",
                    "symbol": symbol,
                    "expected_owner": owner,
                    "definitions": definitions,
                }
            )

    report_constructors = [
        module
        for module, text in sources.items()
        if "HostReportSnapshot(" in text
        and module != "tests/fixtures/netsec_legacy_v2_runtime/host_report_snapshot.py"
    ]
    if report_constructors:
        failures.append({"kind": "report_snapshot_constructed_outside_owner", "modules": report_constructors})
    runner_constructors = [
        module
        for module, text in sources.items()
        if "HostTargetLoopRunner(" in text
        and module != "tests/fixtures/netsec_legacy_v2_runtime/host_target_worker.py"
    ]
    if runner_constructors:
        failures.append({"kind": "host_runner_constructed_outside_owner", "modules": runner_constructors})

    state_writers = [
        module
        for module, text in sources.items()
        if re.search(r"(?m)^\s*def\s+save_host_target_state\b", text)
    ]
    expected_writers = {
        "services/api/netsec_control_plane/store.py",
        "services/api/netsec_control_plane/sql_store.py",
    }
    if set(state_writers) != expected_writers:
        failures.append({"kind": "host_state_writer_ownership_conflict", "modules": state_writers})
    transition_callers = {
        module
        for module, text in sources.items()
        if "validate_host_target_state_transition(" in text
        and module != "services/api/netsec_control_plane/host_target_state_contract.py"
    }
    if not expected_writers.issubset(transition_callers):
        failures.append(
            {
                "kind": "state_transition_contract_not_enforced",
                "expected_callers": sorted(expected_writers),
                "actual_callers": sorted(transition_callers),
            }
        )
    sql_writer = sources.get("services/api/netsec_control_plane/sql_store.py", "")
    if "write_revision" not in sql_writer or "with_for_update()" not in sql_writer:
        failures.append({"kind": "host_state_compare_and_swap_missing"})

    loop_source = sources.get("tests/fixtures/netsec_legacy_v2_runtime/host_target_loop.py", "")
    if "blocked_by_closure_priority" in loop_source:
        failures.append({"kind": "platform_replaces_model_closure_decision"})
    if "def _record_closure_priority_advisory(" not in loop_source:
        failures.append({"kind": "closure_priority_advisory_missing"})
    if "def _enforce_closure_priority(" in loop_source:
        failures.append({"kind": "retired_closure_priority_blocker_still_present"})
    for symbol in (
        "_automatic_safe_get_sweep_calls",
        "_promote_ready_candidate_drafts",
    ):
        if symbol in loop_source:
            failures.append(
                {
                    "kind": "platform_replaces_model_target_or_claim_choice",
                    "symbol": symbol,
                }
            )
    if "coverage_lane_hard_required" in loop_source:
        failures.append({"kind": "platform_vetoes_model_proof_lane"})

    helper_source = sources.get("services/api/netsec_control_plane/app_helpers.py", "")
    for symbol in (
        "run_endpoint_coverage_closure",
        "_host_run_capability_probe_pass",
        "_declare_probe_outcome_on_channel",
    ):
        if symbol in helper_source:
            failures.append(
                {
                    "kind": "retired_platform_target_probe_path_still_present",
                    "symbol": symbol,
                }
            )
    if "def _host_stage_" in helper_source:
        failures.append({"kind": "retired_host_stage_projection_definition_present"})

    app_source = sources.get("services/api/netsec_control_plane/app.py", "")
    if "def _host_stage_" in app_source:
        failures.append({"kind": "retired_host_stage_helper_definition_present"})

    host_route_source = sources.get(
        "services/api/netsec_control_plane/route_engagements_hosts.py",
        "",
    )
    if host_route_source:
        for marker in (
            "run-endpoint-coverage-closure",
            "run-capability-probes",
            "_close_terminal_host_endpoint_coverage",
        ):
            if marker in host_route_source:
                failures.append(
                    {
                        "kind": "platform_target_action_reachable_from_host_route",
                        "marker": marker,
                    }
                )
        if 'event_type="host.session.finished"' not in host_route_source:
            failures.append({"kind": "terminal_lifecycle_event_missing"})

    for raw in manifest.get("retired_contracts") or ():
        row = dict(raw) if isinstance(raw, Mapping) else {}
        for module in row.get("required_callers") or ():
            if "is_retired_execution_task(" not in sources.get(str(module), ""):
                failures.append({"kind": "retired_host_task_rejector_not_enforced", "module": str(module)})
        module_path, _, symbol = str(row.get("rejector") or "").partition(":")
        if not symbol or not _defines_symbol(sources.get(module_path, ""), symbol):
            failures.append({"kind": "retired_host_task_rejector_missing", "rejector": str(row.get("rejector") or "")})

    return {
        "schema_version": SCHEMA_VERSION,
        "passed": not failures,
        "owner_count": len(owners),
        "failures": failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = evaluate_runtime_ownership(_load(args.manifest), root=args.root)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
