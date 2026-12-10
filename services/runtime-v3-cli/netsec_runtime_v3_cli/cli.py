from __future__ import annotations

import argparse
import json
import sys

from .headless import (
    HeadlessInfrastructureError,
    HeadlessPersistenceError,
    HeadlessRunner,
    load_challenge,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netsec")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Run one headless Runtime V3 challenge")
    run.add_argument("--task", required=True, help="Challenge YAML file")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        challenge = load_challenge(args.task)
        result = HeadlessRunner().run(challenge)
    except HeadlessInfrastructureError as exc:
        print(f"netsec: infrastructure: {exc}", file=sys.stderr)
        return 30
    except HeadlessPersistenceError as exc:
        print(f"netsec: persistence: {exc}", file=sys.stderr)
        return 20
    except Exception as exc:  # noqa: BLE001 - configuration boundary
        print(f"netsec: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    payload = {
        "schema_version": "netsec.runtime_v3_result/1",
        "run_id": result.run_id,
        "status": result.status.value,
        "reason": result.reason.value,
        "exit_code": result.exit_code,
        "database_path": result.database_path,
        "result_path": result.result_path,
        "report_path": result.report_path,
        "report_status": result.report_status,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
