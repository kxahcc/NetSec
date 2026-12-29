#!/usr/bin/env python3
"""Prepare or execute a controlled Runtime V3 benchmark A/B ablation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
for path in (
    ROOT,
    ROOT / "packages" / "contracts",
    ROOT / "services" / "control_plane",
    ROOT / "services" / "execution",
    ROOT / "services" / "knowledge",
    ROOT / "services" / "skills",
    ROOT / "services" / "web_intel",
    ROOT / "services" / "cli",
):
    value = str(path)
    if value not in sys.path:
        sys.path.insert(0, value)

from netsec_runtime_v3_cli.benchmark_ablation import (  # noqa: E402
    execute_ablation,
    prepare_ablation,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Run every prepared variant; otherwise only prepare and validate inputs",
    )
    args = parser.parse_args(argv)
    plan = prepare_ablation(args.manifest, args.output)
    summary_path = ""
    status = "prepared"
    if args.execute:
        summary = execute_ablation(plan)
        summary_path = summary.summary_path
        status = summary.status
    print(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_benchmark_ablation_run/1",
                "status": status,
                "ablation_id": plan.ablation_id,
                "plan_path": plan.plan_path,
                "summary_path": summary_path,
                "variant_count": len(plan.variants),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if status in {"prepared", "completed"} else 10


if __name__ == "__main__":
    raise SystemExit(main())
