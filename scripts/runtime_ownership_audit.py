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
DEFAULT_MANIFEST = Path("docs/runtime-ownership.json")


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _source_files(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.glob("services/**/*.py")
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
        "build_host_report_snapshot": "services/api/netsec_control_plane/host_report_snapshot.py",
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
        and module != "services/api/netsec_control_plane/host_report_snapshot.py"
    ]
    if report_constructors:
        failures.append({"kind": "report_snapshot_constructed_outside_owner", "modules": report_constructors})
    runner_constructors = [
        module
        for module, text in sources.items()
        if "HostTargetLoopRunner(" in text
        and module != "services/api/netsec_control_plane/host_target_worker.py"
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

    loop_source = sources.get("services/agent-framework/netsec_agent_framework/host_target_loop.py", "")
    if "blocked_by_closure_priority" in loop_source:
        failures.append({"kind": "platform_replaces_model_closure_decision"})
    if "def _record_closure_priority_advisory(" not in loop_source:
        failures.append({"kind": "closure_priority_advisory_missing"})
    if "def _enforce_closure_priority(" in loop_source:
        failures.append({"kind": "retired_closure_priority_blocker_still_present"})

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
