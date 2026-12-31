from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .headless import (
    HeadlessResult,
    HeadlessInfrastructureError,
    HeadlessPersistenceError,
    HeadlessRunner,
    clear_control,
    load_challenge,
    request_control,
)
from .headless_publication import with_publication_overrides
from .challenge_session import ChallengeSessionManager
from .benchmark_campaign import (
    BenchmarkSuiteHarness,
    benchmark_suite_result_payload,
)
from .benchmark_brief import (
    brief_digest,
    compile_benchmark_brief,
    compiled_brief_payload,
    load_benchmark_brief_contract,
    plan_benchmark_brief_contract,
    resolve_brief_provider_config,
)
from .competition import (
    CompetitionHarness,
    CompetitionLimits,
    competition_result_payload,
)
from .competition_campaign import (
    CompetitionCampaignHarness,
    competition_campaign_result_payload,
    load_competition_campaign,
)
from .environment_cli import (
    add_environment,
    list_environments,
    remove_environment,
    show_environment,
)
from .mcp_cli import (
    add_mcp_connector,
    list_mcp_connectors,
    probe_connector,
    remove_mcp_connector,
)
from .onboarding import check_environment_profile, diagnose_runtime_home, initialize_runtime_home
from .runtime_home import RuntimeHome
from .serve_cli import serve_control_plane, serve_worker


def _home_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--home",
        default="",
        help="Runtime durable home (defaults to NETSEC_HOME or <repo>/runtime)",
    )


def _json_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON (all CLI onboarding commands already use JSON)",
    )


def _budget_override_arguments(
    parser: argparse.ArgumentParser,
    *,
    include_steps: bool = False,
) -> None:
    if include_steps:
        parser.add_argument(
            "--max-steps",
            type=int,
            default=None,
            help="Extend max_steps when resuming an existing run",
        )
    parser.add_argument(
        "--max-cost-usd",
        type=float,
        default=None,
        help="Set or extend the finite cost ceiling",
    )
    parser.add_argument(
        "--max-uncached-tokens",
        type=int,
        default=None,
        help="Set or extend the finite uncached-token ceiling",
    )
    parser.add_argument(
        "--max-total-tokens",
        type=int,
        default=None,
        help="Optional set or extension of the cumulative total-token ceiling",
    )
    parser.add_argument(
        "--max-tool-calls",
        type=int,
        default=None,
        help="Set or extend the finite tool-call ceiling",
    )


def _budget_override_values(
    args: argparse.Namespace,
    *,
    include_steps: bool = False,
) -> dict[str, int | float]:
    values: dict[str, int | float] = {}
    if include_steps and getattr(args, "max_steps", None) is not None:
        values["max_steps"] = int(args.max_steps)
    for attribute in (
        "max_cost_usd",
        "max_uncached_tokens",
        "max_total_tokens",
        "max_tool_calls",
    ):
        value = getattr(args, attribute, None)
        if value is not None:
            values[attribute] = value
    return values


def _publication_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--publish-home",
        default=None,
        help="Publish this headless Run into the product database at this runtime home",
    )
    parser.add_argument(
        "--no-publish",
        action="store_true",
        help="Disable publication configured by the challenge",
    )
    parser.add_argument("--project-id", default=None)
    parser.add_argument("--project-title", default=None)
    parser.add_argument("--work-session-title", default=None)


def _publication_overrides(args: argparse.Namespace) -> dict[str, Any]:
    if getattr(args, "no_publish", False):
        if getattr(args, "publish_home", None):
            raise ValueError("--no-publish cannot be combined with --publish-home")
        return {"enabled": False}
    values: dict[str, Any] = {}
    publish_home = getattr(args, "publish_home", None)
    if publish_home:
        values["enabled"] = True
        values["runtime_home"] = str(Path(publish_home).expanduser().resolve())
    for attribute in ("project_id", "project_title", "work_session_title"):
        value = getattr(args, attribute, None)
        if value is not None:
            values["enabled"] = True
            values[attribute] = value
    return values


def _published_challenge(path_value: str, args: argparse.Namespace) -> Any:
    challenge = load_challenge(path_value)
    return with_publication_overrides(challenge, _publication_overrides(args))


def _environment_add_parser(commands: Any) -> None:
    env = commands.add_parser("env", help="Configure and inspect execution environments")
    env_commands = env.add_subparsers(dest="env_command", required=True)

    list_parser = env_commands.add_parser("list", help="List effective environment profiles")
    _home_argument(list_parser)
    _json_argument(list_parser)
    show_parser = env_commands.add_parser("show", help="Show one environment profile")
    show_parser.add_argument("profile_id")
    _home_argument(show_parser)
    _json_argument(show_parser)
    check_parser = env_commands.add_parser("check", help="Run readiness for one environment profile")
    check_parser.add_argument("profile_id")
    check_parser.add_argument("--probe", action="store_true")
    _home_argument(check_parser)
    _json_argument(check_parser)
    remove_parser = env_commands.add_parser("remove", help="Remove one operator environment override")
    remove_parser.add_argument("profile_id")
    _home_argument(remove_parser)
    _json_argument(remove_parser)

    common = argparse.ArgumentParser(add_help=False)
    _home_argument(common)
    _json_argument(common)
    common.add_argument("--title", default="")
    common.add_argument("--description", default="")
    common.add_argument("--environment-id", default="")
    common.add_argument("--pack", action="append", default=[], dest="packs")
    common.add_argument("--approval-policy", choices=("manual", "auto"), default="manual")
    common.add_argument("--timeout-seconds", type=float, default=120.0)
    common.add_argument("--actor-id", default="operator")

    add_parser = env_commands.add_parser("add", help="Add or replace an operator environment")
    add_kinds = add_parser.add_subparsers(dest="environment_kind", required=True)
    local = add_kinds.add_parser("local", parents=[common], help="Local VM execution")
    local.add_argument("profile_id")
    local.add_argument("--workspace", default="")
    local.add_argument("--network-policy", default="operator_trusted")
    local.add_argument("--browser", action="store_true")
    local.add_argument("--browser-executable", default="")
    local.add_argument("--browser-timeout-ms", type=int, default=0)

    ssh = add_kinds.add_parser("ssh", parents=[common], help="SSH-backed execution VM")
    ssh.add_argument("profile_id")
    ssh.add_argument("--host", required=True)
    ssh.add_argument("--user", default="")
    ssh.add_argument("--port", type=int, default=22)
    ssh.add_argument("--known-hosts", required=True)
    ssh.add_argument("--identity", default="")
    ssh.add_argument("--certificate", default="")
    ssh.add_argument("--proxy-jump", default="")
    ssh.add_argument("--identities-only", action="store_true")
    ssh.add_argument("--remote-workspace", default="/workspace")
    ssh.add_argument("--capability-worker", action="store_true")
    ssh.add_argument("--python-binary", default="python3")
    ssh.add_argument("--browser-worker", action="store_true")
    ssh.add_argument("--browser-executable", default="")
    ssh.add_argument("--browser-timeout-ms", type=int, default=0)
    ssh.add_argument("--network-policy", default="operator_trusted")

    docker = add_kinds.add_parser("docker", parents=[common], help="Docker execution container")
    docker.add_argument("profile_id")
    docker.add_argument("--image", required=True)
    docker.add_argument("--engine", default="docker")
    docker.add_argument("--network-mode", default="none")
    docker.add_argument("--workspace-mount", default="/workspace")
    docker.add_argument("--container-user", default="65532:65532")
    docker.add_argument("--memory", default="1g")
    docker.add_argument("--cpus", default="2")
    docker.add_argument("--pids-limit", type=int, default=512)
    docker.add_argument("--tmpfs-size", default="128m")
    docker.add_argument("--output-limit", type=int, default=1_000_000)
    docker.add_argument("--workspace", default="")
    docker.add_argument("--workspace-mb", type=float, default=2048.0)

    mcp_profile = add_kinds.add_parser("mcp", parents=[common], help="Remote MCP execution boundary")
    mcp_profile.add_argument("profile_id")

    mcp = env_commands.add_parser("mcp", help="Configure external MCP connectors")
    mcp_commands = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_list = mcp_commands.add_parser("list", help="List configured MCP connectors")
    _home_argument(mcp_list)
    _json_argument(mcp_list)
    mcp_add = mcp_commands.add_parser("add", help="Add or replace one MCP connector")
    mcp_add.add_argument("server_id")
    mcp_add.add_argument("--transport", choices=("stdio", "http"), required=True)
    mcp_add.add_argument("--url", default="")
    mcp_add.add_argument("--command-json", default="")
    mcp_add.add_argument("--credential-env", action="append", default=[])
    mcp_add.add_argument("--risk-level", choices=("low", "medium", "high"), default="low")
    mcp_add.add_argument("--approved", action="store_true")
    mcp_add.add_argument("--disabled", action="store_true")
    mcp_add.add_argument("--prompt-hint", default="")
    mcp_add.add_argument("--notes", default="")
    mcp_add.add_argument("--actor-id", default="operator")
    mcp_add.add_argument("--reason", default="CLI updated external MCP connector")
    _home_argument(mcp_add)
    _json_argument(mcp_add)
    mcp_remove = mcp_commands.add_parser("remove", help="Remove one MCP connector")
    mcp_remove.add_argument("server_id")
    mcp_remove.add_argument("--actor-id", default="operator")
    mcp_remove.add_argument("--reason", default="CLI removed external MCP connector")
    _home_argument(mcp_remove)
    _json_argument(mcp_remove)
    mcp_probe = mcp_commands.add_parser("probe", help="Run read-only MCP initialize/tools-list probe")
    mcp_probe.add_argument("server_id")
    mcp_probe.add_argument("--timeout-seconds", type=float, default=10.0)
    mcp_probe.add_argument("--no-persist", action="store_true")
    mcp_probe.add_argument("--actor-id", default="operator")
    _home_argument(mcp_probe)
    _json_argument(mcp_probe)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netsec")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Initialize a durable Runtime V3 home")
    _home_argument(init)
    _json_argument(init)
    doctor = commands.add_parser("doctor", help="Diagnose Runtime V3 startup readiness")
    _home_argument(doctor)
    _json_argument(doctor)
    doctor.add_argument("--probe", action="store_true")
    doctor.add_argument("--environment", default="")
    doctor.add_argument("--strict", action="store_true")
    serve = commands.add_parser("serve", help="Run the Runtime V3 control plane")
    _home_argument(serve)
    _json_argument(serve)
    serve.add_argument("--host", default=os.environ.get("NETSEC_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(os.environ.get("NETSEC_PORT", "8000")))
    serve.add_argument(
        "--auth",
        action=argparse.BooleanOptionalAction,
        default=True,
        dest="auth_enabled",
        help="Require the single-admin login (default: enabled; use --no-auth for a trusted local-only run).",
    )
    serve.add_argument("--database-url", default=None)
    serve.add_argument("--no-auto-recover", action="store_true")
    serve.add_argument("--no-background-services", action="store_true")
    serve.add_argument("--check", action="store_true")
    worker = commands.add_parser("worker", help="Run Runtime V3 background maintenance")
    _home_argument(worker)
    _json_argument(worker)
    worker.add_argument("--once", action="store_true")
    worker.add_argument("--no-auto-recover", action="store_true")
    _environment_add_parser(commands)
    run = commands.add_parser("run", help="Run one headless Runtime V3 challenge")
    run.add_argument("--task", required=True, help="Challenge YAML file")
    run.add_argument("--resume", action="store_true", help="Resume a paused or partial run")
    run.add_argument("--max-steps", type=int, default=None)
    _budget_override_arguments(run)
    _publication_arguments(run)
    for command, help_text in (
        ("status", "Inspect one headless Runtime V3 run"),
        ("pause", "Request pause for a running headless run"),
        ("cancel", "Request cancellation for a headless run"),
    ):
        child = commands.add_parser(command, help=help_text)
        child.add_argument("--task", required=True, help="Challenge YAML file")
        _publication_arguments(child)
    resume = commands.add_parser("resume", help="Resume a paused or partial headless run")
    resume.add_argument("--task", required=True, help="Challenge YAML file")
    resume.add_argument("--max-steps", type=int, default=None)
    _budget_override_arguments(resume)
    _publication_arguments(resume)
    competition = commands.add_parser(
        "competition",
        help="Run one declarative competition task or a bounded campaign",
    )
    target = competition.add_mutually_exclusive_group(required=True)
    target.add_argument("--task", help="Competition task YAML")
    target.add_argument("--campaign", help="Competition campaign YAML")
    target.add_argument(
        "--benchmark",
        help="Catalog-driven benchmark suite YAML",
    )
    target.add_argument(
        "--brief",
        help="Operator benchmark brief (SP markdown) to compile into a suite",
    )
    competition.add_argument(
        "--provider-config",
        default="",
        help="Optional non-secret model provider JSON/YAML for brief compilation",
    )
    competition.add_argument(
        "--brief-contract",
        default="",
        help="Pre-extracted benchmark brief contract JSON/YAML",
    )
    competition.add_argument(
        "--compile-dir",
        default="",
        help="Directory for compiled benchmark brief artifacts",
    )
    competition.add_argument(
        "--target-scope",
        action="append",
        default=[],
        help="Explicit authorized benchmark target CIDR; may be repeated",
    )
    competition.add_argument(
        "--execute",
        action="store_true",
        help="Execute the compiled brief suite after validation",
    )
    competition.add_argument(
        "--sessions-dir",
        default="runtime-v3-competition-sessions",
        help="Root for isolated durable sessions",
    )
    competition.add_argument("--session-id", default="")
    competition.add_argument(
        "--resume",
        action="store_true",
        help="Resume or inspect existing durable competition session(s)",
    )
    _budget_override_arguments(competition, include_steps=True)
    _publication_arguments(competition)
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
        "project_id": result.project_id,
        "work_session_id": result.work_session_id,
        "provider_failure": dict(result.provider_failure),
    }


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        if args.command == "init":
            home = RuntimeHome.discover(args.home)
            payload = initialize_runtime_home(home)
            return_code = 0
        elif args.command == "doctor":
            home = RuntimeHome.discover(args.home)
            payload = diagnose_runtime_home(
                home,
                probe=args.probe,
                environment_profile=str(args.environment or ""),
            )
            return_code = (
                2
                if payload["status"] == "blocked"
                else 1
                if args.strict and payload["status"] != "ready"
                else 0
            )
        elif args.command == "serve":
            payload = serve_control_plane(RuntimeHome.discover(args.home), args)
            return_code = 0
        elif args.command == "worker":
            payload = serve_worker(RuntimeHome.discover(args.home), args)
            return_code = 0
        elif args.command == "env":
            home = RuntimeHome.discover(getattr(args, "home", ""))
            if args.env_command == "list":
                payload = list_environments(home)
            elif args.env_command == "show":
                payload = show_environment(home, args.profile_id)
            elif args.env_command == "check":
                payload = check_environment_profile(
                    home,
                    args.profile_id,
                    probe=args.probe,
                )
            elif args.env_command == "remove":
                payload = remove_environment(home, args.profile_id)
            elif args.env_command == "add":
                payload = add_environment(
                    home,
                    args.environment_kind,
                    args.profile_id,
                    args,
                )
            elif args.env_command == "mcp":
                if args.mcp_command == "list":
                    payload = list_mcp_connectors(home)
                elif args.mcp_command == "add":
                    payload = add_mcp_connector(home, args.server_id, args)
                elif args.mcp_command == "remove":
                    payload = remove_mcp_connector(
                        home,
                        args.server_id,
                        actor_id=args.actor_id,
                        reason=args.reason,
                    )
                elif args.mcp_command == "probe":
                    payload = probe_connector(
                        home,
                        args.server_id,
                        timeout_seconds=args.timeout_seconds,
                        persist=not args.no_persist,
                        actor_id=args.actor_id,
                    )
                else:
                    raise ValueError(f"unsupported mcp command: {args.mcp_command}")
            else:
                raise ValueError(f"unsupported env command: {args.env_command}")
            return_code = 0
        elif args.command == "run":
            challenge = _published_challenge(args.task, args)
            run_kwargs: dict[str, object] = {}
            if args.resume:
                run_kwargs["resume"] = True
            if args.max_steps is not None:
                run_kwargs["max_steps_override"] = args.max_steps
            budget_overrides = _budget_override_values(args)
            if budget_overrides:
                run_kwargs["limit_overrides"] = budget_overrides
            result = (
                HeadlessRunner().run(challenge, **run_kwargs)
                if run_kwargs
                else HeadlessRunner().run(challenge)
            )
            payload = _headless_result_payload(result)
            return_code = result.exit_code
        elif args.command == "status":
            challenge = _published_challenge(args.task, args)
            payload = HeadlessRunner().status(challenge)
            return_code = 0
        elif args.command in {"pause", "cancel"}:
            challenge = _published_challenge(args.task, args)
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
            challenge = _published_challenge(args.task, args)
            clear_control(challenge, "pause")
            budget_overrides = _budget_override_values(args)
            result = HeadlessRunner().run(
                challenge,
                resume=True,
                max_steps_override=args.max_steps,
                limit_overrides=budget_overrides or None,
            )
            payload = _headless_result_payload(result)
            return_code = result.exit_code
        elif args.command == "competition":
            publication_overrides = _publication_overrides(args)
            if args.brief:
                if args.session_id:
                    raise ValueError("--session-id is only valid with a single --task")
                brief_path = Path(args.brief).expanduser().resolve()
                if not brief_path.is_file():
                    raise ValueError("benchmark brief file does not exist")
                brief_text = brief_path.read_text(encoding="utf-8")
                provider_config = resolve_brief_provider_config(
                    args.provider_config or None
                )
                if args.brief_contract:
                    contract = load_benchmark_brief_contract(args.brief_contract)
                    planner_usage: dict[str, object] = {}
                else:
                    contract, planner_usage = plan_benchmark_brief_contract(
                        brief_text,
                        provider_config=provider_config,
                    )
                target_scopes = list(args.target_scope or [])
                if not target_scopes:
                    environment_scopes = os.environ.get(
                        "NETSEC_BENCHMARK_TARGET_SCOPE", ""
                    )
                    target_scopes = [
                        item.strip()
                        for item in environment_scopes.split(",")
                        if item.strip()
                    ]
                compile_dir = (
                    Path(args.compile_dir).expanduser().resolve()
                    if args.compile_dir
                    else Path(args.sessions_dir).expanduser().resolve()
                    / ".benchmark-briefs"
                    / f"{contract.benchmark_id}-{brief_digest(brief_text)[:12]}"
                )
                compiled = compile_benchmark_brief(
                    brief_path=brief_path,
                    contract=contract,
                    provider_config=provider_config,
                    target_scopes=target_scopes,
                    output_dir=compile_dir,
                    budget_overrides=_budget_override_values(
                        args,
                        include_steps=True,
                    ),
                )
                payload = {
                    "schema_version": "netsec.runtime_v3_benchmark_brief_execution/1",
                    "compilation": compiled_brief_payload(compiled),
                    "planner_usage": planner_usage,
                    "executed": False,
                }
                return_code = 0
                if args.execute:
                    publication_overrides.pop("work_session_title", None)
                    result = BenchmarkSuiteHarness(
                        args.sessions_dir,
                        recover_on_start=args.resume,
                    ).run(
                        compiled.suite_path,
                        resume=args.resume,
                        publication_overrides=publication_overrides,
                    )
                    payload["executed"] = True
                    payload["result"] = benchmark_suite_result_payload(result)
                    return_code = result.exit_code
            elif args.benchmark:
                if _budget_override_values(args, include_steps=True):
                    raise ValueError(
                        "budget overrides are only supported with --task"
                    )
                if args.session_id:
                    raise ValueError(
                        "--session-id is only valid with a single --task"
                    )
                if args.work_session_title:
                    raise ValueError(
                        "--work-session-title is only valid with --task"
                    )
                publication_overrides.pop("work_session_title", None)
                result = BenchmarkSuiteHarness(
                    args.sessions_dir,
                    recover_on_start=args.resume,
                ).run(
                    args.benchmark,
                    resume=args.resume,
                    publication_overrides=publication_overrides,
                )
                payload = benchmark_suite_result_payload(result)
                return_code = result.exit_code
            elif args.campaign:
                if _budget_override_values(args, include_steps=True):
                    raise ValueError(
                        "budget overrides are only supported with --task"
                    )
                if args.session_id:
                    raise ValueError(
                        "--session-id is only valid with a single --task"
                    )
                campaign = load_competition_campaign(args.campaign)
                manager = ChallengeSessionManager(
                    args.sessions_dir,
                    max_workers=campaign.spec.max_parallel,
                    recover_on_start=args.resume,
                    publication_overrides=publication_overrides,
                )
                try:
                    result = CompetitionCampaignHarness(manager).run_loaded(
                        campaign,
                        resume=args.resume,
                    )
                finally:
                    manager.close()
                payload = competition_campaign_result_payload(result)
                return_code = result.exit_code
            else:
                manager = ChallengeSessionManager(
                    args.sessions_dir,
                    publication_overrides=publication_overrides,
                )
                budget_overrides = _budget_override_values(
                    args,
                    include_steps=True,
                )
                limit_overrides = (
                    CompetitionLimits(**budget_overrides)
                    if budget_overrides
                    else None
                )
                try:
                    result = CompetitionHarness(manager).run(
                        args.task,
                        session_id=args.session_id,
                        resume=args.resume,
                        limit_overrides=limit_overrides,
                    )
                finally:
                    manager.close()
                payload = competition_result_payload(result)
                return_code = result.exit_code
        else:
            raise ValueError(f"unsupported command: {args.command}")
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
