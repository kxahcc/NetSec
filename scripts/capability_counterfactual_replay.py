#!/usr/bin/env python3
"""Re-project frozen accepted verdicts through the current canonical reducer.

This closes an important gap in ordinary trace replay: reading the frozen
``domain_ledger.findings`` count proves only that the historical artifact is
unchanged. It does not prove that the current reducer still projects every
accepted verdict into a finding. This harness removes the frozen finding rows,
replays accepted finding verdicts as terminal Judge obligations, and checks
that each verdict remains represented by a current canonical finding.
"""

from __future__ import annotations

import argparse
import copy
import gzip
import json
import sys
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from netsec_agent_framework.domain_ledger import (  # noqa: E402
    build_canonical_domain_ledger,
)
from netsec_legacy_v2_runtime.host_target_loop import HostTargetLoopState  # noqa: E402


DEFAULT_BASELINES = (
    (124, Path("docs/history/runs/r124-host-contract-trace.json.gz"), 20),
    (145, Path("docs/history/runs/r145-host-contract-trace.json.gz"), 16),
)


def _read_trace(path: Path) -> dict[str, Any]:
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            payload = json.load(handle)
    else:
        payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path} is not a trace envelope")
    return payload


def _accepted_finding_verdicts(ledger: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in ledger.get("verdicts") or ()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").strip().lower() == "accepted"
        and str(row.get("claim_kind") or "finding").strip().lower() == "finding"
        and str(row.get("claim_class") or "").strip()
        and str(row.get("target") or "").strip()
    ]


def _state_payload(trace: Mapping[str, Any], run_id: str) -> tuple[dict[str, Any], list[str]]:
    raw = copy.deepcopy(trace.get("host_state"))
    if not isinstance(raw, dict):
        raise ValueError("trace has no Host state")
    ledger = raw.get("domain_ledger")
    ledger = ledger if isinstance(ledger, Mapping) else {}
    accepted = _accepted_finding_verdicts(ledger)

    raw.setdefault("engagement_id", str(trace.get("engagement_id") or f"r{run_id}"))
    raw.setdefault("host_run_id", f"r{run_id}-counterfactual")
    raw.setdefault("target", "http://target.test")
    if isinstance(raw.get("tool_usage"), list):
        raw["tool_usage"] = {
            str(row.get("tool_id") or index): row
            for index, row in enumerate(raw["tool_usage"])
            if isinstance(row, Mapping)
        }

    # The frozen findings are deliberately discarded. Only the Judge-owned
    # accepted verdicts enter this reducer run, so the result is produced by
    # current projection code rather than copied from historical output.
    raw["obligations"] = {
        f"counterfactual:{row.get('verdict_id') or index}": {
            **row,
            "id": f"counterfactual:{row.get('verdict_id') or index}",
            "hypothesis_id": str(row.get("hypothesis_id") or ""),
            "source_hypothesis_id": str(row.get("hypothesis_id") or ""),
            "status": "accepted",
        }
        for index, row in enumerate(accepted)
    }
    return raw, [
        str(row.get("hypothesis_id") or row.get("verdict_id") or index)
        for index, row in enumerate(accepted)
    ]


def replay_one(run_id: int, path: Path, expected: int) -> dict[str, Any]:
    trace = _read_trace(path)
    state_payload, accepted_ids = _state_payload(trace, str(run_id))
    state = HostTargetLoopState.model_validate(state_payload)
    ledger = build_canonical_domain_ledger(state)
    # Terminal obligations create new deterministic verdict ids, so hypothesis
    # identity is the stable join key across the frozen and current reducers.
    represented = {
        finding.hypothesis_id
        for finding in ledger.findings
        if finding.hypothesis_id
    }
    missing = sorted(set(accepted_ids) - represented)
    return {
        "run_id": f"r{run_id}",
        "trace": str(path),
        "expected_floor": expected,
        "frozen_accepted_finding_verdicts": len(accepted_ids),
        "projected_findings": len(ledger.findings),
        "missing_accepted_verdict_ids": missing,
        "passed": not missing and len(ledger.findings) >= expected,
    }


def replay(
    baselines: tuple[tuple[int, Path, int], ...] = DEFAULT_BASELINES,
) -> dict[str, Any]:
    rows = [replay_one(run_id, path, expected) for run_id, path, expected in baselines]
    return {
        "schema_version": "netsec.capability_counterfactual_replay/1",
        "passed": all(row["passed"] for row in rows),
        "comparisons": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = replay()
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
