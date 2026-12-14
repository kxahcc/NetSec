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
from .challenge_session import ChallengeSessionManager
from .competition import CompetitionHarness, competition_result_payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netsec")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Run one headless Runtime V3 challenge")
    run.add_argument("--task", required=True, help="Challenge YAML file")
    competition = commands.add_parser(
        "competition",
        help="Run one declarative competition task with isolated session lifecycle",
    )
    competition.add_argument("--task", required=True, help="Competition task YAML")
    competition.add_argument(
        "--sessions-dir",
        default="runtime-v3-competition-sessions",
        help="Root for isolated durable sessions",
    )
    competition.add_argument("--session-id", default="")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        if args.command == "run":
            challenge = load_challenge(args.task)
            result = HeadlessRunner().run(challenge)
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
                "answer": result.answer,
            }
            return_code = result.exit_code
        else:
            manager = ChallengeSessionManager(args.sessions_dir)
            try:
                result = CompetitionHarness(manager).run(
                    args.task,
                    session_id=args.session_id,
                )
            finally:
                manager.close()
            payload = competition_result_payload(result)
            return_code = result.exit_code
    except HeadlessInfrastructureError as exc:
        print(f"netsec: infrastructure: {exc}", file=sys.stderr)
        return 30
    except HeadlessPersistenceError as exc:
        print(f"netsec: persistence: {exc}", file=sys.stderr)
        return 20
    except Exception as exc:  # noqa: BLE001 - configuration boundary
        print(f"netsec: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
