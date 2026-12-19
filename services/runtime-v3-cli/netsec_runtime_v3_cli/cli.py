from __future__ import annotations

import argparse
import json
import sys

from .headless import (
    HeadlessResult,
    HeadlessInfrastructureError,
    HeadlessPersistenceError,
    HeadlessRunner,
    clear_control,
    load_challenge,
    request_control,
)
from .challenge_session import ChallengeSessionManager
from .competition import CompetitionHarness, competition_result_payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netsec")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Run one headless Runtime V3 challenge")
    run.add_argument("--task", required=True, help="Challenge YAML file")
    run.add_argument("--resume", action="store_true", help="Resume a paused or partial run")
    run.add_argument("--max-steps", type=int, default=None)
    for command, help_text in (
        ("status", "Inspect one headless Runtime V3 run"),
        ("pause", "Request pause for a running headless run"),
        ("cancel", "Request cancellation for a headless run"),
    ):
        child = commands.add_parser(command, help=help_text)
        child.add_argument("--task", required=True, help="Challenge YAML file")
    resume = commands.add_parser("resume", help="Resume a paused or partial headless run")
    resume.add_argument("--task", required=True, help="Challenge YAML file")
    resume.add_argument("--max-steps", type=int, default=None)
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
    competition.add_argument(
        "--resume",
        action="store_true",
        help="Resume or inspect an existing durable competition session",
    )
    return parser


def _headless_result_payload(result: HeadlessResult) -> dict[str, object]:
    return {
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


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        if args.command == "run":
            challenge = load_challenge(args.task)
            run_kwargs: dict[str, object] = {}
            if args.resume:
                run_kwargs["resume"] = True
            if args.max_steps is not None:
                run_kwargs["max_steps_override"] = args.max_steps
            result = (
                HeadlessRunner().run(challenge, **run_kwargs)
                if run_kwargs
                else HeadlessRunner().run(challenge)
            )
            payload = _headless_result_payload(result)
            return_code = result.exit_code
        elif args.command == "status":
            challenge = load_challenge(args.task)
            payload = HeadlessRunner().status(challenge)
            return_code = 0
        elif args.command in {"pause", "cancel"}:
            challenge = load_challenge(args.task)
            state = HeadlessRunner().status(challenge)
            if state["status"] not in {"planned", "running", "paused"}:
                raise ValueError(
                    f"run {state['run_id']} is terminal and cannot be {args.command}ed"
                )
            control_path = request_control(challenge, args.command)
            payload = {
                "schema_version": "netsec.runtime_v3_control/1",
                "run_id": state["run_id"],
                "control": args.command,
                "accepted": True,
                "control_path": str(control_path),
            }
            return_code = 0
        elif args.command == "resume":
            challenge = load_challenge(args.task)
            clear_control(challenge, "pause")
            result = HeadlessRunner().run(
                challenge,
                resume=True,
                max_steps_override=args.max_steps,
            )
            payload = _headless_result_payload(result)
            return_code = result.exit_code
        else:
            manager = ChallengeSessionManager(args.sessions_dir)
            try:
                result = CompetitionHarness(manager).run(
                    args.task,
                    session_id=args.session_id,
                    resume=args.resume,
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
