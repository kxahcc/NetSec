from __future__ import annotations

import argparse
import os
import json
import shlex
import shutil
import sys
from dataclasses import asdict
from dataclasses import replace
from pathlib import Path
from typing import Any

from agent.core.config import apply_runtime_environment, load_app_config
from agent.core.executor import ToolExecutor
from agent.core.models import Decision, ToolCall
from agent.core.orchestrator import RunOrchestrator
from agent.core.orchestrator import CONTROL_TOOL_CALLS
from agent.core.orchestrator import _assistant_message_with_tool_calls, _normalized_tool_calls
from agent.core.orchestrator import _normalize_operator_choice_text
from agent.core.orchestrator import _select_attack_surface_from_choice
from agent.core.orchestrator import _select_operator_option_from_choice
from agent.core.render import (
    render_decision_context_json,
    render_run_dashboard,
    render_run_overview,
    render_session_recap,
    render_session_replay,
    render_session_trace,
)
from agent.core.policy import PolicyEngine
from agent.core.policy import describe_mode
from agent.core.prompts import SYSTEM_PROMPT
from agent.core.redaction import strip_ansi_control
from agent.core.run_state import PRESENTATION_PROFILE_DEMO_DUAL_VULN, RunState
from agent.core.tool_call import tool_call_from_deepseek, tool_call_from_json
from agent.core.tool_call import tool_call_arguments, tool_call_function_name
from agent.core.tool_arguments import normalize_tool_arguments
from agent.core.tool_registry import ToolRegistry, is_internal_binary
from agent.core.targets import format_candidate_table
from agent.core.skills import load_skill_by_name, load_skill_memory, search_skills
from agent.core.tool_discovery import discover_known_tools
from agent.core.v2_context import load_v2_agent_context_file
from agent.integrations.mcp import (
    mcp_prompt_content,
    mcp_prompt_descriptors,
    mcp_resource_content,
    mcp_resource_descriptors,
    mcp_runtime_resources,
    registry_to_mcp_tools,
)
from agent.integrations.skills import export_run_skill
from agent.integrations.tool_runtime_manifest import HostToolRuntimeManifestConfig, build_host_tool_runtime_manifest
from agent.reports.bundle import export_run_bundle
from agent.llm.factory import build_provider
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore
from agent.ui.rich_console import print_candidate_selection, print_live_event
from agent.ui.textual_app import TextualUnavailable, run_textual_browser
from agent.ui.workbench import TextualUnavailable as WorkbenchTextualUnavailable
from agent.ui.workbench import run_textual_workbench
from agent.ui.wizard import options_to_run_kwargs, run_start_wizard


DEFAULT_CONFIG = "configs/runtime.defaults.yaml"
DEFAULT_TOOLS = "configs/tool-registry.yaml"


LEGACY_RUNTIME_OVERRIDE_ENV = "NETSEC_ALLOW_LEGACY_AGENT_RUNTIME"
_LEGACY_EXECUTION_COMMANDS = frozenset({"run", "start", "present", "workbench"})


def _legacy_runtime_execution_requested(args: argparse.Namespace) -> bool:
    if args.command in _LEGACY_EXECUTION_COMMANDS:
        return True
    return args.command == "runs" and getattr(args, "runs_command", "") == "resume"


def _legacy_runtime_disabled_message(args: argparse.Namespace) -> str:
    command = str(getattr(args, "command", ""))
    if command == "runs":
        command = f"runs {getattr(args, 'runs_command', '')}".strip()
    return (
        f"Legacy Agent runtime command '{command}' is retired. Use the V2 web UI or "
        "netsec-v2-control-plane. Set NETSEC_ALLOW_LEGACY_AGENT_RUNTIME=1 only for "
        "an explicit offline migration/debug session."
    )



def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if _legacy_runtime_execution_requested(args) and os.getenv(
        LEGACY_RUNTIME_OVERRIDE_ENV
    ) != "1":
        print(_legacy_runtime_disabled_message(args), file=sys.stderr)
        return 2
    try:
        if args.command == "list-tools":
            return cmd_list_tools(args)
        if args.command in {"dry-run-tool", "run-tool"}:
            return cmd_run_tool(args)
        if args.command == "ask-once":
            return cmd_ask_once(args)
        if args.command == "run":
            return cmd_run(args)
        if args.command == "start":
            return cmd_start(args)
        if args.command == "present":
            return cmd_present(args)
        if args.command == "runs":
            return cmd_runs(args)
        if args.command == "doctor":
            return cmd_doctor(args)
        if args.command == "config":
            return cmd_config(args)
        if args.command == "tool-runtime":
            return cmd_tool_runtime(args)
        if args.command == "mcp":
            return cmd_mcp(args)
        if args.command == "skills":
            return cmd_skills(args)
        if args.command == "profiles":
            return cmd_profiles(args)
        if args.command == "tui":
            return cmd_tui(args)
        if args.command == "workbench":
            return cmd_workbench(args)
        if args.command == "tools":
            return cmd_tools(args)
    except Exception as exc:  # noqa: BLE001 - CLI should print user-facing errors.
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DeepSeek-driven NetSec Agent prototype")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="V2 runtime profile YAML path")
    parser.add_argument("--tools", default=DEFAULT_TOOLS, help="Tool registry YAML path")

    subparsers = parser.add_subparsers(dest="command")

    list_tools = subparsers.add_parser("list-tools", help="List model-visible tool capabilities")
    list_tools.add_argument("--phase", help="Filter tools by attack-chain phase")
    list_tools.add_argument("--json", action="store_true", help="Print DeepSeek tool schema JSON")

    dry_run = subparsers.add_parser("dry-run-tool", help="Evaluate policy and print command without execution")
    _add_tool_args(dry_run)

    run_tool = subparsers.add_parser("run-tool", help="Run a registered tool after policy evaluation")
    _add_tool_args(run_tool)
    run_tool.add_argument("--execute", action="store_true", help="Actually execute the tool")

    ask_once = subparsers.add_parser("ask-once", help="Ask DeepSeek to choose one tool for the current state")
    ask_once.add_argument("--phase", default="target_confirmation", help="Current attack-chain phase")
    ask_once.add_argument("--goal", required=True, help="Run goal for the model")
    ask_once.add_argument("--state", default="{}", help="JSON state summary for the model")
    ask_once.add_argument("--execute", action="store_true", help="Execute chosen tool after policy approval")
    ask_once.add_argument("--confirmed", action="store_true", help="Mark required human gate as confirmed")

    run = subparsers.add_parser("run", help="Run the LLM-first Agent harness loop")
    target_group = run.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--target", help="Direct target IP or host")
    target_group.add_argument("--manifest", help="Target manifest YAML path")
    target_group.add_argument("--authorized-scope", help="Authorized CIDR for bounded discovery")
    run.add_argument("--selected-target", help="Confirmed target from discovery candidates")
    run.add_argument("--execute", action="store_true", help="Actually execute approved safe tools")
    run.add_argument("--confirmed", action="store_true", help="Mark required human gate as confirmed")
    run.add_argument("--max-steps", type=int, default=None, help="Maximum LLM planning/execution loop steps; defaults to config max_llm_turns")
    run.add_argument(
        "--mode",
        choices=["safe_mode", "manual_review", "open_mode"],
        help="Override configured risk mode for this run",
    )
    run.add_argument("--ask-model", action="store_true", help="Diagnostic fallback option; normal V2 runs are model-driven")
    run.add_argument("--planner", default="deepseek", choices=["deepseek", "heuristic"], help="Planner to use; heuristic is fallback/testing only")
    run.add_argument("--provider", help="Override LLM provider name, e.g. deepseek or ollama")
    run.add_argument("--backend", help="Override LLM provider backend, e.g. auto, litellm, openai_compatible")
    run.add_argument("--model", help="Override model name")
    run.add_argument("--base-url", help="Override provider base URL")
    run.add_argument("--api-path", help="Override provider API path")
    run.add_argument("--auth-env", help="Override provider auth environment variable")
    _add_mcp_client_args(run)
    _add_msf_args(run)
    run.add_argument("--interactive-target", action="store_true", help="Prompt for target selection after discovery")
    run.add_argument("--interactive-gates", action="store_true", help="Prompt when a policy gate can be confirmed in the current mode")
    run.add_argument("--interactive-attack-surface", action="store_true", help="Prompt to choose one attack surface before RCE/control attempts when multiple candidates exist")
    run.add_argument("--attack-surface-focus", help="Non-interactive attack surface focus string, e.g. tcp:8080, log4j, or CVE-2021-44228")
    run.add_argument("--interactive-control-strategy", action="store_true", help="Prompt after command primitive/L4 proof to choose post-primitive direction")
    run.add_argument("--control-strategy", help="Non-interactive control strategy, e.g. feedback_session_first or command_primitive_then_impact")
    run.add_argument("--interactive-l4-command", action="store_true", help="Prompt after feedback-capable L4 to choose the target-side command to run")
    run.add_argument("--l4-command", help="Non-interactive target-side command to execute through an established L4 channel")
    run.add_argument("--interactive-impact-goal", action="store_true", help="Prompt after L4/command primitive to choose the L5 impact objective")
    run.add_argument("--impact-goal", help="Non-interactive impact goal or free text, e.g. stop_selected_service, write_marker_file, or custom: open calc.exe")
    run.add_argument(
        "--agent-context-file",
        "--v2-context-file",
        dest="agent_context_file",
        help="V2 Agent Context Pack JSON generated by the control plane for this Host Agent run",
    )
    run.add_argument("--live", action="store_true", help="Print live Agent loop events while running")
    run.add_argument("--rich", action="store_true", help="Use optional Rich rendering when installed")

    subparsers.add_parser("start", help="Interactive wizard for a user-friendly Agent run")
    subparsers.add_parser("present", help="Interactive demo channel for the known two-vulnerability lab")

    runs = subparsers.add_parser("runs", help="Inspect prior Agent runs")
    runs_sub = runs.add_subparsers(dest="runs_command", required=True)
    runs_list = runs_sub.add_parser("list", help="List run directories")
    runs_list.add_argument("--limit", type=int, default=10)
    runs_show = runs_sub.add_parser("show", help="Show a run state or report summary")
    runs_show.add_argument("run_id")
    runs_overview = runs_sub.add_parser("overview", help="Show a compact run overview")
    runs_overview.add_argument("run_id")
    runs_status = runs_sub.add_parser("status", help="Show an operator-friendly run dashboard")
    runs_status.add_argument("run_id")
    runs_context = runs_sub.add_parser("context", help="Show the current decision context JSON")
    runs_context.add_argument("run_id")
    runs_context.add_argument("--max-steps", type=int, default=None)
    runs_recap = runs_sub.add_parser("recap", help="Show the latest runtime session recap")
    runs_recap.add_argument("run_id")
    runs_recap.add_argument("--json", action="store_true", help="Print recap JSON")
    runs_session = runs_sub.add_parser("session", help="Show the persisted session index")
    runs_session.add_argument("run_id")
    runs_checkpoints = runs_sub.add_parser("checkpoints", help="List persisted checkpoints for a run")
    runs_checkpoints.add_argument("run_id")
    runs_transcript = runs_sub.add_parser("transcript", help="Show recent session transcript events")
    runs_transcript.add_argument("run_id")
    runs_transcript.add_argument("--limit", type=int, default=20)
    runs_metasploit = runs_sub.add_parser("metasploit", help="Show persisted Metasploit RPC/session state")
    runs_metasploit.add_argument("run_id")
    runs_replay = runs_sub.add_parser("replay", help="Show a deterministic replay summary for a session")
    runs_replay.add_argument("run_id")
    runs_replay.add_argument("--limit", type=int, default=20)
    runs_replay.add_argument("--json", action="store_true", help="Print replay summary as JSON")
    runs_trace = runs_sub.add_parser("trace", help="Show a compact operator trace for a session")
    runs_trace.add_argument("run_id")
    runs_trace.add_argument("--limit", type=int, default=20)
    runs_watch = runs_sub.add_parser("watch", help="Follow a run with periodic status refresh")
    runs_watch.add_argument("run_id")
    runs_watch.add_argument("--limit", type=int, default=12)
    runs_watch.add_argument("--interval", type=float, default=3.0)
    runs_watch.add_argument("--json", action="store_true", help="Print machine-readable snapshots")
    runs_verify = runs_sub.add_parser("verify", help="Verify persisted session snapshots")
    runs_verify.add_argument("run_id")
    runs_bundle = runs_sub.add_parser("bundle", help="Export a run directory as a portable zip bundle")
    runs_bundle.add_argument("run_id")
    runs_bundle.add_argument("--output", help="Output zip path")
    runs_resume = runs_sub.add_parser("resume", help="Resume a run from the latest or selected checkpoint")
    runs_resume.add_argument("run_id")
    runs_resume.add_argument("--checkpoint", help="Checkpoint id, path, or latest.json")
    runs_resume.add_argument("--execute", action="store_true", help="Actually execute approved safe tools")
    runs_resume.add_argument("--confirmed", action="store_true", help="Mark required human gate as confirmed")
    runs_resume.add_argument("--max-steps", type=int, default=None, help="Maximum LLM planning/execution loop steps; defaults to config max_llm_turns")
    runs_resume.add_argument(
        "--mode",
        choices=["safe_mode", "manual_review", "open_mode"],
        help="Override configured risk mode while resuming",
    )
    runs_resume.add_argument("--planner", default="deepseek", choices=["deepseek", "heuristic"], help="Planner to use after resume")
    runs_resume.add_argument("--provider", help="Override LLM provider name")
    runs_resume.add_argument("--backend", help="Override LLM provider backend")
    runs_resume.add_argument("--model", help="Override model name")
    runs_resume.add_argument("--base-url", help="Override provider base URL")
    runs_resume.add_argument("--api-path", help="Override provider API path")
    runs_resume.add_argument("--auth-env", help="Override provider auth environment variable")
    _add_mcp_client_args(runs_resume)
    _add_msf_args(runs_resume)
    runs_resume.add_argument("--interactive-gates", action="store_true", help="Prompt when a policy gate can be confirmed in the current mode")
    runs_resume.add_argument("--interactive-attack-surface", action="store_true", help="Prompt to choose one attack surface before RCE/control attempts when multiple candidates exist")
    runs_resume.add_argument("--attack-surface-focus", help="Non-interactive attack surface focus string, e.g. tcp:8080, log4j, or CVE-2021-44228")
    runs_resume.add_argument("--interactive-control-strategy", action="store_true", help="Prompt after command primitive/L4 proof to choose post-primitive direction")
    runs_resume.add_argument("--control-strategy", help="Non-interactive control strategy, e.g. feedback_session_first or command_primitive_then_impact")
    runs_resume.add_argument("--interactive-l4-command", action="store_true", help="Prompt after feedback-capable L4 to choose the target-side command to run")
    runs_resume.add_argument("--l4-command", help="Non-interactive target-side command to execute through an established L4 channel")
    runs_resume.add_argument("--interactive-impact-goal", action="store_true", help="Prompt after L4/command primitive to choose the L5 impact objective")
    runs_resume.add_argument("--impact-goal", help="Non-interactive impact goal or free text, e.g. stop_selected_service, write_marker_file, or custom: open calc.exe")
    runs_resume.add_argument(
        "--agent-context-file",
        "--v2-context-file",
        dest="agent_context_file",
        help="V2 Agent Context Pack JSON generated by the control plane for this Host Agent run",
    )
    runs_resume.add_argument("--live", action="store_true", help="Print live Agent loop events while resuming")
    runs_resume.add_argument("--rich", action="store_true", help="Use optional Rich rendering when installed")

    config = subparsers.add_parser("config", help="Configuration utilities")
    config_sub = config.add_subparsers(dest="config_command", required=True)
    config_sub.add_parser("validate", help="Validate runtime profile and tool registry config")

    doctor = subparsers.add_parser("doctor", help="Check config, registry, and local tool availability without scanning")
    doctor.add_argument("--json", action="store_true", help="Print machine-readable doctor output")
    doctor.add_argument("--phase", help="Only check tools visible in a specific phase")

    tool_runtime = subparsers.add_parser("tool-runtime", help="Inspect native Tool Runtime tools, resources, and prompts")
    _add_tool_runtime_inspection_subcommands(tool_runtime, dest="tool_runtime_command", legacy_mcp=False)

    mcp = subparsers.add_parser("mcp", help="MCP bridge diagnostics; normal V2 Host runs use native Tool Runtime")
    mcp_sub = _add_tool_runtime_inspection_subcommands(mcp, dest="mcp_command", legacy_mcp=True)
    mcp_serve = mcp_sub.add_parser("serve", help="Start the minimal stdio MCP server")
    mcp_serve.add_argument("--execute", action="store_true", help="Execute approved tool calls instead of dry-run")
    mcp_serve.add_argument("--confirmed", action="store_true", help="Treat human gates as confirmed")
    mcp_serve.add_argument("--transport", choices=["stdio", "http"], default="stdio", help="Serve MCP JSON-RPC over stdio or HTTP POST")
    mcp_serve.add_argument("--host", default="127.0.0.1", help="HTTP bind host")
    mcp_serve.add_argument("--port", type=int, default=8765, help="HTTP bind port")

    skills = subparsers.add_parser("skills", help="Export reusable Agent skills from prior runs")
    skills_sub = skills.add_subparsers(dest="skills_command", required=True)
    skills_export = skills_sub.add_parser("export", help="Export a run into a reusable skill package")
    skills_export.add_argument("run_id")
    skills_export.add_argument("--output-dir", default="artifacts/skills", help="Directory for generated skills")
    skills_export.add_argument("--name", help="Skill directory name")
    skills_export.add_argument("--include-raw", action="store_true", help="Record source run path in the skill manifest")
    skills_list = skills_sub.add_parser("list", help="List exported skill packages")
    skills_list.add_argument("--output-dir", default="artifacts/skills")
    skills_search = skills_sub.add_parser("search", help="Search skill packages with optional run-state ranking")
    skills_search.add_argument("--output-dir", default="artifacts/skills")
    skills_search.add_argument("--query", default="", help="Free-text skill query")
    skills_search.add_argument("--run-id", help="Rank skills against a specific run state")
    skills_search.add_argument("--limit", type=int, default=8)
    skills_search.add_argument("--json", action="store_true", help="Print machine-readable search results")
    skills_load = skills_sub.add_parser("load", help="Load one skill package in compact form")
    skills_load.add_argument("name", help="Skill name or directory")
    skills_load.add_argument("--output-dir", default="artifacts/skills")
    skills_load.add_argument("--run-id", help="Load skill with run-state ranking context")
    skills_load.add_argument("--json", action="store_true", help="Print machine-readable loaded skill")

    profiles = subparsers.add_parser("profiles", help="Inspect runtime profiles and risk modes")
    profiles_sub = profiles.add_subparsers(dest="profiles_command", required=True)
    profiles_sub.add_parser("show", help="Show the effective runtime/model/tool profile")
    profiles_sub.add_parser("modes", help="Show supported risk modes and gate behavior")

    tui = subparsers.add_parser("tui", help="Open optional Textual run browser")
    tui.add_argument("--run-id", help="Run id to preselect")

    workbench = subparsers.add_parser("workbench", help="Open the interactive Agent workbench")
    workbench.add_argument("--run-id", help="Run id to preselect")

    tools = subparsers.add_parser("tools", help="Inspect installed and registered tool inventory")
    tools_sub = tools.add_subparsers(dest="tools_command", required=True)
    tools_inventory = tools_sub.add_parser("inventory", help="Show Kali tool inventory and adapter coverage")
    tools_inventory.add_argument("--json", action="store_true", help="Print machine-readable inventory")
    tools_skills = tools_sub.add_parser("skills", help="Show runtime-loadable skill memories")
    tools_skills.add_argument("--skills-root", default="artifacts/skills")
    tools_skills.add_argument("--json", action="store_true")

    return parser


def _add_tool_runtime_inspection_subcommands(
    parser: argparse.ArgumentParser,
    *,
    dest: str,
    legacy_mcp: bool,
) -> Any:
    subcommands = parser.add_subparsers(dest=dest, required=True)
    label = "MCP-compatible" if legacy_mcp else "Tool Runtime"
    tools = subcommands.add_parser("tools", help=f"Print {label} tool descriptors")
    tools.add_argument("--phase", help="Filter tools by attack-chain phase")
    tools.add_argument("--full", action="store_true", help="Print full registered tool schemas instead of compact index descriptors")
    tools.add_argument("--bootstrap-only", action="store_true", help="Print only stable bootstrap tools")
    tools.add_argument("--no-bootstrap", action="store_true", help="Do not include bootstrap tools in the descriptor list")
    runtime = subcommands.add_parser("runtime", help="Print Tool Runtime resources and run/session views")
    runtime.add_argument("--json", action="store_true", help="Print machine-readable runtime output")
    manifest = subcommands.add_parser("manifest", help="Print the Host Tool Runtime manifest given to V2 Host runs")
    manifest.add_argument("--phase", default="", help="Current Host phase used to scope registered native tools")
    manifest.add_argument("--json", action="store_true", help="Print machine-readable manifest output")
    manifest.add_argument("--max-tools", type=int, default=24, help="Maximum registered native tools to include")
    manifest.add_argument(
        "--agent-context-file",
        "--v2-context-file",
        dest="agent_context_file",
        help="Optional V2 Agent Context Pack JSON to include tool catalog / external MCP preflight summary",
    )
    resources = subcommands.add_parser("resources", help="Print Tool Runtime resource descriptors")
    resources.add_argument("--json", action="store_true", help="Print machine-readable resource descriptors")
    resource = subcommands.add_parser("resource", help="Read one Tool Runtime resource payload")
    resource.add_argument("uri", help="Resource URI, for example netsec://current-context")
    resource.add_argument("--json", action="store_true", help="Print the raw resource content wrapper")
    prompts = subcommands.add_parser("prompts", help="Print Tool Runtime prompt descriptors")
    prompts.add_argument("--json", action="store_true", help="Print machine-readable prompt descriptors")
    prompt = subcommands.add_parser("prompt", help="Print a Tool Runtime prompt content payload")
    prompt.add_argument("name", help="Prompt name")
    prompt.add_argument("--json", action="store_true", help="Print machine-readable prompt payload")
    return subcommands


def _add_tool_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tool-id", required=True, help="Registered tool id")
    parser.add_argument("--arguments", help="JSON tool arguments")
    parser.add_argument("--arguments-file", help="Path to JSON file with tool arguments")
    parser.add_argument("--confirmed", action="store_true", help="Mark required human gate as confirmed")


def _add_msf_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--msf-adapter", help="Override NETSEC_MSF_ADAPTER")
    parser.add_argument("--msf-host", help="Override MSF_RPC_HOST")
    parser.add_argument("--msf-port", help="Override MSF_RPC_PORT")
    parser.add_argument("--msf-user", help="Override MSF_RPC_USER")
    parser.add_argument("--msf-pass", help="Override MSF_RPC_PASS")
    parser.add_argument("--msf-workspace", help="Override MSF_WORKSPACE")


def _add_mcp_client_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--tool-client",
        dest="tool_client_mode",
        choices=["native", "mcp_stdio", "mcp_http"],
        help=(
            "Override run.tool_client_mode. Native is the V2 default for Kali adapters; "
            "mcp_stdio/mcp_http are bridge diagnostics, not the normal local-tool path."
        ),
    )
    parser.add_argument(
        "--mcp-client",
        dest="mcp_client_mode",
        choices=["in_process", "stdio", "remote_http"],
        help="Deprecated alias for --tool-client; in_process maps to native, stdio to mcp_stdio, remote_http to mcp_http.",
    )
    parser.add_argument("--mcp-remote-url", help="HTTP JSON-RPC MCP bridge endpoint when --tool-client mcp_http")
    parser.add_argument(
        "--mcp-stdio-command",
        help="Optional stdio MCP bridge command prefix. Defaults to diagnostic internal bridge: python -m agent mcp serve",
    )


def cmd_list_tools(args: argparse.Namespace) -> int:
    registry = ToolRegistry.from_file(args.tools)
    if args.json:
        print(json.dumps(registry.to_deepseek_tools(phase=args.phase), ensure_ascii=False, indent=2))
        return 0

    for tool in registry.list(phase=args.phase):
        print(f"{tool.id:32s} {tool.category:24s} risk={tool.risk_level:8s} phases={','.join(tool.phases)}")
    return 0


def cmd_run_tool(args: argparse.Namespace) -> int:
    execute = bool(getattr(args, "execute", False)) and args.command == "run-tool"
    app_config, registry, store, policy, executor = _runtime(args, execute=execute, confirmed=args.confirmed)
    tool = registry.get(args.tool_id)
    tool_call = tool_call_from_json(args.tool_id, _load_tool_arguments(args))
    tool_call = ToolCall(tool_call.tool_id, normalize_tool_arguments(tool, tool_call.arguments), reason=tool_call.reason)
    decision = policy.evaluate(tool, tool_call)
    store.record_policy_decision(decision)

    print(json.dumps(_decision_payload(decision), ensure_ascii=False, indent=2))
    if decision.decision == Decision.REQUIRE_CONFIRMATION and not args.confirmed:
        print("[!] Human confirmation required. Re-run with --confirmed only after approval.", file=sys.stderr)
        return 2
    output = executor.execute(tool, decision)
    print(json.dumps(asdict(output), ensure_ascii=False, indent=2))
    _write_report(store, app_config.run.mode, [asdict(output)])
    return 0 if output.status in {"success", "dry_run", "not_implemented"} else 1


def cmd_ask_once(args: argparse.Namespace) -> int:
    app_config = load_app_config(args.config)
    apply_runtime_environment(app_config)
    app_config = type(app_config)(
        lab=app_config.lab,
        run=app_config.run,
        scope=app_config.scope,
        llm=_override_llm_config(app_config.llm, args),
        integrations=app_config.integrations,
    )
    registry = ToolRegistry.from_file(args.tools)
    store = EvidenceStore(app_config.run.output_dir)
    policy = PolicyEngine(
        scope=app_config.scope,
        mode=app_config.run.mode,
        require_human_gate_for=app_config.run.require_human_gate_for,
        confirmed=args.confirmed,
    )
    executor = ToolExecutor(store, dry_run=not args.execute, registry=registry)
    provider = build_provider(app_config.llm)
    state = json.loads(args.state)
    tools = registry.to_deepseek_tools(phase=args.phase)
    messages = [
        {
            "role": "system",
            "content": SYSTEM_PROMPT,
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "goal": args.goal,
                    "phase": args.phase,
                    "mode": app_config.run.mode,
                    "scope": {
                        "allowed_hosts": app_config.scope.allowed_hosts,
                        "denied_hosts": app_config.scope.denied_hosts,
                    },
                    "state": state,
                },
                ensure_ascii=False,
            ),
        },
    ]

    result = provider.chat(messages=messages, tools=tools)
    normalized_tool_calls = _normalized_tool_calls(result.tool_calls)
    assistant_message = _assistant_message_with_tool_calls(result.message, normalized_tool_calls)
    print(json.dumps(assistant_message, ensure_ascii=False, indent=2))
    if not normalized_tool_calls:
        store.record_event("llm_message", {"message": assistant_message})
        _write_report(store, app_config.run.mode, [])
        return 0

    tool_outputs = []
    for raw_tool_call in normalized_tool_calls:
        function_name = tool_call_function_name(raw_tool_call)
        if function_name in CONTROL_TOOL_CALLS:
            try:
                payload = tool_call_arguments(raw_tool_call)
            except ValueError as exc:
                payload = {"reason": f"Control tool call arguments were invalid: {exc}"}
            payload["action"] = function_name
            store.record_event("llm_control_tool_call", {"phase": args.phase, "action": function_name, "normalized_control": payload})
            print(json.dumps({"handled_as_control": True, "control": payload}, ensure_ascii=False, indent=2))
            if function_name == "request_human_gate" and not args.confirmed:
                print("[!] Human confirmation requested by model control action. Re-run with --confirmed only after approval.", file=sys.stderr)
                _write_report(store, app_config.run.mode, tool_outputs)
                return 2
            continue
        tool_call = tool_call_from_deepseek(raw_tool_call)
        tool = registry.get(tool_call.tool_id)
        tool_call = ToolCall(tool_call.tool_id, normalize_tool_arguments(tool, tool_call.arguments), reason=tool_call.reason)
        decision = policy.evaluate(tool, tool_call)
        store.record_policy_decision(decision)
        print(json.dumps(_decision_payload(decision), ensure_ascii=False, indent=2))
        if decision.decision == Decision.REQUIRE_CONFIRMATION and not args.confirmed:
            print("[!] Human confirmation required. Re-run with --confirmed only after approval.", file=sys.stderr)
            return 2
        output = executor.execute(tool, decision)
        _apply_runtime_registration_to_registry(registry, output)
        tool_outputs.append(asdict(output))
        print(json.dumps(asdict(output), ensure_ascii=False, indent=2))

    _write_report(store, app_config.run.mode, tool_outputs)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    base_config = load_app_config(args.config)
    apply_runtime_environment(base_config)
    llm_config = _override_llm_config(base_config.llm, args)
    run_config = _override_run_config(base_config.run, args)
    _override_runtime_env(args)
    orchestrator = RunOrchestrator(
        config_path=args.config,
        tools_path=args.tools,
        execute=args.execute,
        confirmed=args.confirmed,
        planner=args.planner,
        llm_config=llm_config,
        run_config=run_config,
        event_sink=_rich_live_event_printer if args.live and args.rich else _live_event_printer if args.live else None,
        confirmation_callback=_interactive_gate_callback if args.interactive_gates else None,
        attack_surface_selector=(
            _rich_interactive_attack_surface_selector
            if (getattr(args, "interactive_attack_surface", False) or run_config.interactive_attack_surface_selection) and args.rich
            else _interactive_attack_surface_selector
            if getattr(args, "interactive_attack_surface", False) or run_config.interactive_attack_surface_selection
            else None
        ),
        attack_surface_focus=getattr(args, "attack_surface_focus", None),
        control_strategy_selector=(
            _interactive_control_strategy_selector
            if getattr(args, "interactive_control_strategy", False) or run_config.interactive_control_strategy_selection
            else None
        ),
        control_strategy=getattr(args, "control_strategy", None),
        l4_command_selector=(
            _interactive_l4_command_selector
            if getattr(args, "interactive_l4_command", False) or run_config.interactive_l4_command_selection
            else None
        ),
        l4_command=getattr(args, "l4_command", None),
        impact_goal_selector=(
            _interactive_impact_goal_selector
            if getattr(args, "interactive_impact_goal", False) or run_config.interactive_impact_goal_selection
            else None
        ),
        impact_goal=getattr(args, "impact_goal", None),
        presentation_profile=getattr(args, "presentation_profile", None),
        agent_context_file=getattr(args, "agent_context_file", None),
    )
    if args.live:
        _print_run_banner(args, llm_config, execute=args.execute, confirmed=args.confirmed)
    state = orchestrator.run(
        target=args.target,
        manifest=args.manifest,
        authorized_scope=args.authorized_scope,
        selected_target=args.selected_target,
        max_steps=args.max_steps,
        ask_model=args.ask_model,
        target_selector=_rich_interactive_selector if args.interactive_target and args.rich else _interactive_selector if args.interactive_target else None,
        presentation_profile=getattr(args, "presentation_profile", None),
    )
    print(json.dumps(state.to_dict(), ensure_ascii=False, indent=2))
    print(f"[+] Run directory: {orchestrator.store.run_dir}")
    print(f"[+] Report: {orchestrator.store.run_dir / 'report.md'}")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    app_config = load_app_config(args.config)
    options = run_start_wizard(app_config)
    payload = options_to_run_kwargs(options)
    apply_runtime_environment(app_config)
    _override_runtime_env(argparse.Namespace(**payload))
    common = {
        "config": args.config,
        "tools": args.tools,
        "provider": payload["provider"],
        "model": payload["model"],
        "base_url": payload["base_url"],
        "api_path": payload["api_path"],
        "auth_env": payload["auth_env"],
        "tool_client_mode": payload.get("tool_client_mode"),
        "mcp_client_mode": payload.get("mcp_client_mode"),
        "mcp_remote_url": payload.get("mcp_remote_url"),
        "mcp_stdio_command": payload.get("mcp_stdio_command"),
        "mode": payload["mode"],
        "execute": payload["execute"],
        "confirmed": payload["confirmed"],
        "max_steps": payload["max_steps"],
        "planner": payload["planner"],
        "live": payload["live"],
        "rich": payload["rich"],
        "interactive_gates": payload["interactive_gates"],
        "interactive_attack_surface": payload["interactive_attack_surface"],
        "attack_surface_focus": payload["attack_surface_focus"],
        "interactive_control_strategy": payload["interactive_control_strategy"],
        "control_strategy": payload["control_strategy"],
        "interactive_l4_command": payload["interactive_l4_command"],
        "l4_command": payload["l4_command"],
        "interactive_impact_goal": payload["interactive_impact_goal"],
        "impact_goal": payload["impact_goal"],
    }
    if options.action == "resume":
        namespace = argparse.Namespace(
            command="runs",
            runs_command="resume",
            run_id=payload["run_id"],
            checkpoint=payload["checkpoint"],
            **common,
        )
        return cmd_runs(namespace)
    namespace = argparse.Namespace(
        command="run",
        selected_target=payload["selected_target"],
        target=payload["target"],
        manifest=payload["manifest"],
        authorized_scope=payload["authorized_scope"],
        ask_model=payload["ask_model"],
        interactive_target=payload["interactive_target"],
        **common,
    )
    return cmd_run(namespace)


def cmd_present(args: argparse.Namespace) -> int:
    app_config = load_app_config(args.config)
    present_config = replace(app_config, run=replace(app_config.run, mode="open_mode"))
    options = run_start_wizard(present_config)
    payload = options_to_run_kwargs(options)
    payload["presentation_profile"] = PRESENTATION_PROFILE_DEMO_DUAL_VULN
    apply_runtime_environment(app_config)
    _override_runtime_env(argparse.Namespace(**payload))
    common = {
        "config": args.config,
        "tools": args.tools,
        "provider": payload["provider"],
        "model": payload["model"],
        "base_url": payload["base_url"],
        "api_path": payload["api_path"],
        "auth_env": payload["auth_env"],
        "tool_client_mode": payload.get("tool_client_mode"),
        "mcp_client_mode": payload.get("mcp_client_mode"),
        "mcp_remote_url": payload.get("mcp_remote_url"),
        "mcp_stdio_command": payload.get("mcp_stdio_command"),
        "mode": payload["mode"],
        "execute": payload["execute"],
        "confirmed": payload["confirmed"],
        "max_steps": payload["max_steps"],
        "planner": payload["planner"],
        "live": payload["live"],
        "rich": payload["rich"],
        "interactive_gates": payload["interactive_gates"],
        "interactive_attack_surface": payload["interactive_attack_surface"],
        "attack_surface_focus": payload["attack_surface_focus"],
        "interactive_control_strategy": payload["interactive_control_strategy"],
        "control_strategy": payload["control_strategy"],
        "interactive_l4_command": payload["interactive_l4_command"],
        "l4_command": payload["l4_command"],
        "interactive_impact_goal": payload["interactive_impact_goal"],
        "impact_goal": payload["impact_goal"],
        "presentation_profile": payload["presentation_profile"],
    }
    if options.action == "resume":
        namespace = argparse.Namespace(
            command="runs",
            runs_command="resume",
            run_id=payload["run_id"],
            checkpoint=payload["checkpoint"],
            **common,
        )
        return cmd_runs(namespace)
    namespace = argparse.Namespace(
        command="run",
        selected_target=payload["selected_target"],
        target=payload["target"],
        manifest=payload["manifest"],
        authorized_scope=payload["authorized_scope"],
        ask_model=payload["ask_model"],
        interactive_target=payload["interactive_target"],
        **common,
    )
    return cmd_run(namespace)


def cmd_runs(args: argparse.Namespace) -> int:
    app_config = load_app_config(args.config)
    output_root = Path(app_config.run.output_dir)
    if args.runs_command == "list":
        runs = sorted((path for path in output_root.glob("*") if path.is_dir()), reverse=True)
        for run_dir in runs[: args.limit]:
            state_path = run_dir / "run-state.json"
            report_path = run_dir / "report.md"
            marker = "state" if state_path.exists() else "legacy"
            print(f"{run_dir.name:20s} {marker:8s} report={report_path.exists()}")
        return 0
    if args.runs_command == "show":
        run_dir = output_root / args.run_id
        state_path = run_dir / "run-state.json"
        report_path = run_dir / "report.md"
        if state_path.exists():
            print(state_path.read_text(encoding="utf-8"))
            return 0
        if report_path.exists():
            print(report_path.read_text(encoding="utf-8"))
            return 0
        raise FileNotFoundError(f"No run state or report found for {args.run_id}")
    if args.runs_command == "overview":
        state = _load_run_state(output_root / args.run_id / "run-state.json")
        print(render_run_overview(state))
        return 0
    if args.runs_command == "status":
        run_dir = output_root / args.run_id
        state = _load_run_state(run_dir / "run-state.json")
        session = SessionStore.open_existing(run_dir, args.run_id)
        session_index = session.load_session_index() if session.has_session_data() else None
        snapshot = session.verify_snapshots() if session.has_session_data() else None
        summary = session.build_replay_summary(limit=12) if session.has_session_data() else {}
        print(
            render_run_dashboard(
                state,
                session_index=session_index,
                checkpoint_count=len(session.list_checkpoints()) if session.has_session_data() else 0,
                snapshot_ok=snapshot.get("ok") if snapshot else None,
                replay_summary=summary,
            )
        )
        return 0
    if args.runs_command == "context":
        state = _load_run_state(output_root / args.run_id / "run-state.json")
        session = SessionStore.open_existing(output_root / args.run_id, args.run_id)
        session_index = session.load_session_index() if session.has_session_data() else None
        context_snapshot = session.load_context_snapshot() if session.has_session_data() else None
        if context_snapshot:
            print(json.dumps(context_snapshot, ensure_ascii=False, indent=2))
            return 0
        registry = session.load_tool_registry() or ToolRegistry.from_file(args.tools)
        scope = session.load_scope() or load_app_config(args.config).scope
        print(
            render_decision_context_json(
                state,
                scope,
                registry,
                max_steps=args.max_steps,
                session_index=session_index,
                kali_shell_state=session.load_kali_shell_state() if session.has_session_data() else None,
            )
        )
        return 0
    if args.runs_command == "recap":
        session = _load_session(output_root, args.run_id)
        recap = session.load_recap()
        if args.json:
            print(json.dumps(recap or {}, ensure_ascii=False, indent=2))
        else:
            print(render_session_recap(recap))
        return 0
    if args.runs_command == "session":
        session = _load_session(output_root, args.run_id)
        print(json.dumps(session.load_session_index(), ensure_ascii=False, indent=2))
        return 0
    if args.runs_command == "checkpoints":
        session = _load_session(output_root, args.run_id)
        checkpoints = []
        for path in session.list_checkpoints():
            payload = json.loads(path.read_text(encoding="utf-8"))
            checkpoints.append(
                {
                    "checkpoint_id": payload.get("checkpoint_id"),
                    "event": payload.get("event"),
                    "phase": payload.get("phase"),
                    "step_index": payload.get("step_index"),
                    "created_at": payload.get("created_at"),
                    "path": str(path),
                }
            )
        print(json.dumps(checkpoints, ensure_ascii=False, indent=2))
        return 0
    if args.runs_command == "transcript":
        session = _load_session(output_root, args.run_id)
        entries = session.load_transcript()
        print(json.dumps(entries[-args.limit :], ensure_ascii=False, indent=2))
        return 0
    if args.runs_command == "metasploit":
        session = _load_session(output_root, args.run_id)
        print(json.dumps(session.load_metasploit_state() or {}, ensure_ascii=False, indent=2))
        return 0
    if args.runs_command == "replay":
        session = _load_session(output_root, args.run_id)
        summary = session.build_replay_summary(limit=args.limit)
        if args.json:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        else:
            print(render_session_replay(summary))
        return 0
    if args.runs_command == "trace":
        session = _load_session(output_root, args.run_id)
        summary = session.build_replay_summary(limit=args.limit)
        print(render_session_trace(summary))
        return 0
    if args.runs_command == "watch":
        return _cmd_runs_watch(output_root, args.run_id, limit=args.limit, interval=args.interval, as_json=args.json)
    if args.runs_command == "verify":
        session = _load_session(output_root, args.run_id)
        print(json.dumps(session.verify_snapshots(), ensure_ascii=False, indent=2))
        return 0
    if args.runs_command == "bundle":
        run_dir = output_root / args.run_id
        path = export_run_bundle(run_dir, output_path=args.output)
        print(f"[+] Bundle exported: {path}")
        return 0
    if args.runs_command == "resume":
        base_config = load_app_config(args.config)
        apply_runtime_environment(base_config)
        llm_config = _override_llm_config(base_config.llm, args)
        run_config = _override_run_config(base_config.run, args)
        _override_runtime_env(args)
        orchestrator = RunOrchestrator(
            config_path=args.config,
            tools_path=args.tools,
            execute=args.execute,
            confirmed=args.confirmed,
            planner=args.planner,
            llm_config=llm_config,
            run_config=run_config,
            run_id=args.run_id,
            event_sink=_rich_live_event_printer if args.live and args.rich else _live_event_printer if args.live else None,
            confirmation_callback=_interactive_gate_callback if args.interactive_gates else None,
            attack_surface_selector=(
                _rich_interactive_attack_surface_selector
                if (getattr(args, "interactive_attack_surface", False) or run_config.interactive_attack_surface_selection) and args.rich
                else _interactive_attack_surface_selector
                if getattr(args, "interactive_attack_surface", False) or run_config.interactive_attack_surface_selection
                else None
            ),
            attack_surface_focus=getattr(args, "attack_surface_focus", None),
            control_strategy_selector=(
                _interactive_control_strategy_selector
                if getattr(args, "interactive_control_strategy", False) or run_config.interactive_control_strategy_selection
                else None
            ),
            control_strategy=getattr(args, "control_strategy", None),
            l4_command_selector=(
                _interactive_l4_command_selector
                if getattr(args, "interactive_l4_command", False) or run_config.interactive_l4_command_selection
                else None
            ),
            l4_command=getattr(args, "l4_command", None),
            impact_goal_selector=(
                _interactive_impact_goal_selector
                if getattr(args, "interactive_impact_goal", False) or run_config.interactive_impact_goal_selection
                else None
            ),
            impact_goal=getattr(args, "impact_goal", None),
            presentation_profile=getattr(args, "presentation_profile", None),
            agent_context_file=getattr(args, "agent_context_file", None),
        )
        if args.live:
            _print_run_banner(args, llm_config, execute=args.execute, confirmed=args.confirmed, resume=True)
        state = orchestrator.resume(checkpoint=args.checkpoint, max_steps=args.max_steps)
        print(json.dumps(state.to_dict(), ensure_ascii=False, indent=2))
        print(f"[+] Resumed run directory: {orchestrator.store.run_dir}")
        print(f"[+] Report: {orchestrator.store.run_dir / 'report.md'}")
        return 0
    raise ValueError(f"Unknown runs command: {args.runs_command}")


def cmd_doctor(args: argparse.Namespace) -> int:
    app_config = load_app_config(args.config)
    runtime_env = apply_runtime_environment(app_config)
    registry = ToolRegistry.from_file(args.tools)
    tools = registry.list(phase=args.phase, include_hidden=True)
    tool_rows = []
    for tool in tools:
        is_internal = is_internal_binary(tool.binary)
        path = "<agent-internal>" if is_internal else shutil.which(tool.binary)
        tool_rows.append(
            {
                "id": tool.id,
                "binary": tool.binary,
                "category": tool.category,
                "risk_level": tool.risk_level,
                "phases": list(tool.phases),
                "available": is_internal or bool(path),
                "path": path or "",
                "kind": "internal" if is_internal else "external",
            }
        )
    payload = {
        "config": {
            "runtime_profile": asdict(app_config.lab),
            "mode": app_config.run.mode,
            "output_dir": str(app_config.run.output_dir),
            "allowed_hosts": list(app_config.scope.allowed_hosts),
            "denied_hosts": list(app_config.scope.denied_hosts),
            "llm_provider": app_config.llm.provider,
            "llm_backend": app_config.llm.backend,
            "llm_model": app_config.llm.model,
            "llm_base_url": app_config.llm.base_url,
            "llm_api_path": app_config.llm.api_path,
            "llm_auth_env": app_config.llm.auth_env,
            "integrations": {
                "metasploit": asdict(app_config.integrations.metasploit),
                "applied_env": runtime_env,
            },
        },
        "tools": tool_rows,
        "summary": {
            "tool_count": len(tool_rows),
            "missing_count": sum(1 for row in tool_rows if not row["available"]),
        },
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
        return 0

    print("NetSec Agent Doctor")
    print("===================")
    print(f"Runtime profile: {app_config.lab.name}")
    print(f"Mode: {app_config.run.mode}")
    print(f"Output: {app_config.run.output_dir}")
    print(f"LLM: {app_config.llm.backend} · {app_config.llm.provider} / {app_config.llm.model} (env: {app_config.llm.auth_env})")
    print(f"Base URL: {app_config.llm.base_url}{app_config.llm.api_path}")
    print(f"Metasploit: adapter={runtime_env.get('NETSEC_MSF_ADAPTER', '<unset>')} rpc={runtime_env.get('MSF_RPC_HOST', '<unset>')}:{runtime_env.get('MSF_RPC_PORT', '<unset>')} workspace={runtime_env.get('MSF_WORKSPACE', '<unset>')}")
    print("")
    print("Tools:")
    for row in tool_rows:
        status = "OK" if row["available"] else "MISSING"
        suffix = "built-in" if row["kind"] == "internal" else row["binary"]
        print(f"  {status:7s} {row['id']:32s} {suffix}")
    print("")
    print(f"Missing tools: {payload['summary']['missing_count']} / {payload['summary']['tool_count']}")
    return 0 if payload["summary"]["missing_count"] == 0 else 2


def cmd_config(args: argparse.Namespace) -> int:
    if args.config_command != "validate":
        raise ValueError(f"Unknown config command: {args.config_command}")
    app_config = load_app_config(args.config)
    runtime_env = apply_runtime_environment(app_config)
    registry = ToolRegistry.from_file(args.tools)
    print(
        json.dumps(
            {
                "runtime_profile": asdict(app_config.lab),
                "integrations": {
                    "metasploit": asdict(app_config.integrations.metasploit),
                    "applied_env": runtime_env,
                },
                "mode": app_config.run.mode,
                "allowed_hosts": app_config.scope.allowed_hosts,
                "denied_hosts": app_config.scope.denied_hosts,
                "tool_count": len(registry.list(include_hidden=True)),
            },
            ensure_ascii=False,
            indent=2,
            default=str,
        )
    )
    return 0


def cmd_tool_runtime(args: argparse.Namespace) -> int:
    args.mcp_command = args.tool_runtime_command
    return _cmd_tool_runtime_inspection(args, legacy_mcp=False)


def cmd_mcp(args: argparse.Namespace) -> int:
    return _cmd_tool_runtime_inspection(args, legacy_mcp=True)


def _cmd_tool_runtime_inspection(args: argparse.Namespace, *, legacy_mcp: bool) -> int:
    if args.mcp_command == "tools":
        registry = ToolRegistry.from_file(args.tools)
        tools = registry_to_mcp_tools(
            registry,
            phase=args.phase,
            include_bootstrap=not args.no_bootstrap,
            index_only=not args.full,
        )
        if args.bootstrap_only:
            from agent.integrations.mcp import mcp_bootstrap_tools

            tools = mcp_bootstrap_tools()
        print(json.dumps({"tools": tools}, ensure_ascii=False, indent=2))
        return 0
    if args.mcp_command == "runtime":
        payload = mcp_runtime_resources(config_path=args.config, tools_path=args.tools)
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        print("NetSec Agent MCP Bridge Runtime" if legacy_mcp else "NetSec Agent Tool Runtime")
        print("================================" if legacy_mcp else "=========================")
        print(f"Runs: {payload['run_index']['run_count']}")
        if payload["run_index"]["latest_run_id"]:
            print(f"Latest run: {payload['run_index']['latest_run_id']}")
        print("")
        print("Resources:")
        for resource in payload["resources"]:
            print(f"- {resource.get('uri')}: {resource.get('name')}")
        if payload.get("latest_session", {}).get("has_session"):
            print("")
            print("Latest session:")
            print(f"  run_id: {payload['latest_session'].get('run_id')}")
            print(f"  resume_ready: {payload['latest_session'].get('resume_ready')}")
            print(f"  checkpoint_count: {payload['latest_session'].get('checkpoint_count')}")
        return 0
    if args.mcp_command == "manifest":
        app_config = load_app_config(args.config)
        apply_runtime_environment(app_config)
        registry = ToolRegistry.from_file(args.tools)
        v2_context = load_v2_agent_context_file(getattr(args, "agent_context_file", None))
        manifest = build_host_tool_runtime_manifest(
            registry=registry,
            config_path=args.config,
            tools_path=args.tools,
            config=HostToolRuntimeManifestConfig(
                phase=getattr(args, "phase", "") or "",
                mode=app_config.run.mode,
                max_tools=getattr(args, "max_tools", 24),
                reason="cli_tool_runtime_manifest",
            ),
            client_snapshot={
                "kind": "native_tool_runtime_client",
                "transport": "native_in_process",
                "tool_runtime_model": "builtin_functions_plus_native_adapters",
                "config_path": str(args.config),
                "tools_path": str(args.tools),
            },
            v2_agent_context=v2_context,
        ).as_dict()
        if args.json:
            print(json.dumps(manifest, ensure_ascii=False, indent=2, default=str))
            return 0
        print("NetSec Agent MCP Bridge Manifest" if legacy_mcp else "NetSec Agent Tool Runtime Manifest")
        print("=================================" if legacy_mcp else "===================================")
        print(f"schema: {manifest.get('schema_version')}")
        print(f"runtime: {manifest.get('runtime_model')}")
        print(f"phase: {manifest.get('phase') or 'all'}  mode: {manifest.get('mode')}")
        print(f"hash: {manifest.get('manifest_hash')}")
        metrics = manifest.get("metrics") if isinstance(manifest.get("metrics"), dict) else {}
        print(
            "tools: "
            f"bootstrap={metrics.get('bootstrap_tool_count', 0)} "
            f"native={metrics.get('registered_native_tool_count', 0)} "
            f"missing={metrics.get('missing_native_tool_count', 0)} "
            f"external_mcp={metrics.get('external_mcp_tool_count', 0)}"
        )
        v2_context_summary = manifest.get("v2_context") if isinstance(manifest.get("v2_context"), dict) else {}
        if v2_context_summary.get("context_fingerprint"):
            print(
                "v2_context: "
                f"{v2_context_summary.get('engagement_id')} "
                f"role={v2_context_summary.get('agent_role')} "
                f"phase={v2_context_summary.get('current_phase')}"
            )
        warnings = manifest.get("warnings") if isinstance(manifest.get("warnings"), list) else []
        if warnings:
            print("")
            print("Warnings:")
            for warning in warnings:
                print(f"- {warning}")
        print("")
        print("Bootstrap:")
        for item in manifest.get("bootstrap_tools", [])[:8]:
            if isinstance(item, dict):
                print(f"- {item.get('tool_id')}: {item.get('description')}")
        print("")
        print("Native adapters:")
        for item in manifest.get("registered_native_tools", []):
            if isinstance(item, dict):
                print(
                    f"- {item.get('tool_id')} "
                    f"risk={item.get('risk_level')} "
                    f"availability={item.get('availability')} "
                    f"binary={item.get('binary')}"
                )
        return 0
    if args.mcp_command == "resources":
        payload = {"resources": mcp_resource_descriptors(config_path=args.config, tools_path=args.tools)}
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print("NetSec Agent MCP Bridge Resources" if legacy_mcp else "NetSec Agent Tool Runtime Resources")
            print("==================================" if legacy_mcp else "===================================")
            for item in payload["resources"]:
                print(f"- {item.get('uri')}: {item.get('description')}")
        return 0
    if args.mcp_command == "resource":
        payload = mcp_resource_content(args.uri, config_path=args.config, tools_path=args.tools)
        if payload is None:
            raise ValueError(f"Unknown resource uri: {args.uri}")
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(payload.get("text", ""))
        return 0
    if args.mcp_command == "prompts":
        payload = {"prompts": mcp_prompt_descriptors(config_path=args.config, tools_path=args.tools)}
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print("NetSec Agent MCP Bridge Prompts" if legacy_mcp else "NetSec Agent Tool Runtime Prompts")
            print("================================" if legacy_mcp else "=================================")
            for item in payload["prompts"]:
                print(f"- {item.get('name')}: {item.get('description')}")
        return 0
    if args.mcp_command == "prompt":
        payload = mcp_prompt_content(args.name, config_path=args.config, tools_path=args.tools)
        if payload is None:
            raise ValueError(f"Unknown prompt name: {args.name}")
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"NetSec Agent Prompt: {args.name}")
            print("======================")
            for message in payload.get("messages", []):
                if isinstance(message, dict):
                    role = message.get("role", "assistant")
                    content = message.get("content", "")
                    print(f"[{role}]")
                    print(content)
                    print("")
        return 0
    if args.mcp_command == "serve":
        from agent.mcp_server import main as mcp_main

        server_args = ["--config", args.config, "--tools", args.tools]
        if args.execute:
            server_args.append("--execute")
        if args.confirmed:
            server_args.append("--confirmed")
        server_args.extend(["--transport", args.transport])
        if args.transport == "http":
            server_args.extend(["--host", args.host, "--port", str(args.port)])
        return mcp_main(server_args)
    raise ValueError(f"Unknown mcp command: {args.mcp_command}")


def cmd_skills(args: argparse.Namespace) -> int:
    if args.skills_command == "export":
        app_config = load_app_config(args.config)
        run_dir = Path(app_config.run.output_dir) / args.run_id
        skill_dir = export_run_skill(
            run_dir=run_dir,
            run_id=args.run_id,
            output_dir=args.output_dir,
            name=args.name,
            include_raw=args.include_raw,
        )
        print(f"[+] Skill exported: {skill_dir}")
        print(f"[+] Skill file: {skill_dir / 'SKILL.md'}")
        return 0
    if args.skills_command == "list":
        root = Path(args.output_dir)
        if not root.exists():
            return 0
        for path in sorted(root.iterdir()):
            if path.is_dir() and (path / "SKILL.md").exists():
                print(path.name)
        return 0
    if args.skills_command == "search":
        state = _load_run_state_for_skills(args.config, args.run_id) if getattr(args, "run_id", None) else None
        results = search_skills(
            query=args.query,
            skills_root=args.output_dir,
            state=state,
            max_results=args.limit,
        )
        if args.json:
            print(json.dumps({"skills": results}, ensure_ascii=False, indent=2))
            return 0
        if not results:
            print("No skills found.")
            return 0
        print("NetSec Agent Skill Search")
        print("========================")
        for skill in results:
            print(
                f"- {skill['name']} score={skill['score']} mode={skill['mode']} source={skill['source_run_id']}"
            )
            summary = str(skill.get("summary") or "").strip()
            if summary:
                print(f"  {summary}")
            preview = str(skill.get("guidance_preview") or "").strip()
            if preview:
                print(f"  {preview[:180]}")
        return 0
    if args.skills_command == "load":
        state = _load_run_state_for_skills(args.config, args.run_id) if getattr(args, "run_id", None) else None
        loaded = load_skill_by_name(name=args.name, skills_root=args.output_dir, state=state)
        if args.json:
            print(json.dumps(loaded, ensure_ascii=False, indent=2))
            return 0
        print("NetSec Agent Skill Load")
        print("======================")
        print(f"Name: {loaded.get('name')}")
        print(f"Path: {loaded.get('path')}")
        print(f"Mode: {loaded.get('mode')}")
        print(f"Source run: {loaded.get('source_run_id')}")
        print(f"Score: {loaded.get('score')}")
        guidance = str(loaded.get("guidance") or "").strip()
        if guidance:
            print("")
            print(guidance[:2000])
        return 0
    raise ValueError(f"Unknown skills command: {args.skills_command}")


def cmd_profiles(args: argparse.Namespace) -> int:
    app_config = load_app_config(args.config)
    registry = ToolRegistry.from_file(args.tools)
    if args.profiles_command == "show":
        tools_by_phase: dict[str, list[str]] = {}
        for tool in registry.list(include_hidden=False):
            for phase in tool.phases:
                tools_by_phase.setdefault(phase, []).append(tool.id)
        payload = {
            "runtime_profile": {
                "name": app_config.lab.name,
                "manifest": str(app_config.lab.manifest or ""),
            },
            "run": {
                "mode": app_config.run.mode,
                "output_dir": str(app_config.run.output_dir),
                "require_human_gate_for": list(app_config.run.require_human_gate_for),
            },
            "scope": {
                "allowed_hosts": list(app_config.scope.allowed_hosts),
                "denied_hosts": list(app_config.scope.denied_hosts),
                "allow_subnet_targets": app_config.scope.allow_subnet_targets,
                "max_hosts_per_run": app_config.scope.max_hosts_per_run,
            },
            "llm": {
                "provider": app_config.llm.provider,
                "backend": app_config.llm.backend,
                "model": app_config.llm.model,
                "endpoint": f"{app_config.llm.base_url}{app_config.llm.api_path}",
                "auth_env": app_config.llm.auth_env,
            },
            "tools_by_phase": {phase: sorted(ids) for phase, ids in sorted(tools_by_phase.items())},
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    if args.profiles_command == "modes":
        print(
            json.dumps(
                {
                    "safe_mode": {
                        "purpose": describe_mode("safe_mode"),
                        "high_risk": "blocked; confirmation cannot override mode floor",
                        "default": True,
                    },
                    "manual_review": {
                        "purpose": describe_mode("manual_review"),
                        "high_risk": "risky tool execution is available to the Agent but pauses for operator approval",
                    },
                    "open_mode": {
                        "purpose": describe_mode("open_mode"),
                        "high_risk": "no extra risk gate inside authorized scope",
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    raise ValueError(f"Unknown profiles command: {args.profiles_command}")


def cmd_tui(args: argparse.Namespace) -> int:
    app_config = load_app_config(args.config)
    try:
        run_textual_browser(app_config.run.output_dir, run_id=args.run_id)
    except TextualUnavailable as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_workbench(args: argparse.Namespace) -> int:
    try:
        run_textual_workbench(args.config, args.tools, load_app_config(args.config).run.output_dir, run_id=args.run_id)
    except (TextualUnavailable, WorkbenchTextualUnavailable) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    registry = ToolRegistry.from_file(args.tools)
    if args.tools_command == "inventory":
        inventory = discover_known_tools(registry)
        if args.json:
            print(json.dumps(inventory, ensure_ascii=False, indent=2))
            return 0
        print("NetSec Agent Tool Inventory")
        print("===========================")
        print(f"Known: {inventory['known_tool_count']} | Available: {inventory['available_count']} | Registered: {inventory['registered_count']}")
        print("")
        for row in inventory["tools"]:
            status = "OK" if row["available"] else "MISSING"
            registered = ",".join(row["registered_tool_ids"]) if row["registered_tool_ids"] else "-"
            print(f"{status:7s} {row['binary']:16s} risk={row['risk_level']:<8s} registered={registered}")
        return 0
    if args.tools_command == "skills":
        skills = load_skill_memory(skills_root=args.skills_root, max_skills=20)
        if args.json:
            print(json.dumps({"skills": skills}, ensure_ascii=False, indent=2))
            return 0
        if not skills:
            print("No skills found.")
            return 0
        for skill in skills:
            print(f"{skill['name']:32s} score={skill['score']:<3} mode={skill['mode']} source={skill['source_run_id']}")
        return 0
    raise ValueError(f"Unknown tools command: {args.tools_command}")


def _runtime(args: argparse.Namespace, execute: bool, confirmed: bool) -> tuple[Any, ToolRegistry, EvidenceStore, PolicyEngine, ToolExecutor]:
    app_config = load_app_config(args.config)
    apply_runtime_environment(app_config)
    registry = ToolRegistry.from_file(args.tools)
    store = EvidenceStore(app_config.run.output_dir)
    policy = PolicyEngine(
        scope=app_config.scope,
        mode=app_config.run.mode,
        require_human_gate_for=app_config.run.require_human_gate_for,
        confirmed=confirmed,
    )
    executor = ToolExecutor(store, dry_run=not execute, registry=registry)
    return app_config, registry, store, policy, executor


def _override_llm_config(llm_config, args: argparse.Namespace):
    payload = asdict(llm_config)
    for field in ("provider", "backend", "model", "base_url", "api_path", "auth_env"):
        value = getattr(args, field, None)
        if value:
            payload[field] = value
    return type(llm_config)(**payload)


def _override_run_config(run_config, args: argparse.Namespace):
    payload = asdict(run_config)
    mode = getattr(args, "mode", None)
    if mode:
        payload["mode"] = mode
    mcp_client_mode = getattr(args, "mcp_client_mode", None)
    tool_client_mode = getattr(args, "tool_client_mode", None)
    if tool_client_mode:
        payload["tool_client_mode"] = tool_client_mode
        payload["mcp_client_mode"] = tool_client_mode
    if mcp_client_mode:
        mapped_mode = {
            "in_process": "native",
            "stdio": "mcp_stdio",
            "remote_http": "mcp_http",
        }.get(mcp_client_mode, mcp_client_mode)
        payload["tool_client_mode"] = mapped_mode
        payload["mcp_client_mode"] = mapped_mode
    mcp_remote_url = getattr(args, "mcp_remote_url", None)
    if mcp_remote_url:
        payload["mcp_remote_url"] = mcp_remote_url
    mcp_stdio_command = getattr(args, "mcp_stdio_command", None)
    if mcp_stdio_command:
        payload["mcp_stdio_command"] = tuple(shlex.split(mcp_stdio_command))
    if getattr(args, "interactive_attack_surface", False):
        payload["interactive_attack_surface_selection"] = True
    attack_surface_focus = getattr(args, "attack_surface_focus", None)
    if attack_surface_focus not in (None, ""):
        payload["attack_surface_focus"] = str(attack_surface_focus)
    if getattr(args, "interactive_control_strategy", False):
        payload["interactive_control_strategy_selection"] = True
    control_strategy = getattr(args, "control_strategy", None)
    if control_strategy not in (None, ""):
        payload["control_strategy"] = str(control_strategy)
    if getattr(args, "interactive_l4_command", False):
        payload["interactive_l4_command_selection"] = True
    l4_command = getattr(args, "l4_command", None)
    if l4_command not in (None, ""):
        payload["l4_command"] = str(l4_command)
    if getattr(args, "interactive_impact_goal", False):
        payload["interactive_impact_goal_selection"] = True
    impact_goal = getattr(args, "impact_goal", None)
    if impact_goal not in (None, ""):
        payload["impact_goal"] = str(impact_goal)
    return type(run_config)(**payload)


def _override_runtime_env(args: argparse.Namespace) -> None:
    import os

    mapping = {
        "msf_adapter": "NETSEC_MSF_ADAPTER",
        "msf_host": "MSF_RPC_HOST",
        "msf_port": "MSF_RPC_PORT",
        "msf_user": "MSF_RPC_USER",
        "msf_pass": "MSF_RPC_PASS",
        "msf_workspace": "MSF_WORKSPACE",
    }
    for attr, env_name in mapping.items():
        value = getattr(args, attr, None)
        if value not in (None, ""):
            os.environ[env_name] = str(value)


def _interactive_selector(candidates: list[Any]) -> str:
    print(format_candidate_table(candidates))
    _print_target_selector_guidance(candidates)
    while True:
        choice = input("Select target by number or IP: ").strip()
        if not choice:
            print("Target selection is required.")
            continue
        if choice.isdigit():
            index = int(choice) - 1
            if index < 0 or index >= len(candidates):
                print("Target selection out of range.")
                continue
            return candidates[index].host
        return choice


def _rich_interactive_selector(candidates: list[Any]) -> str:
    if not print_candidate_selection(candidates):
        print(format_candidate_table(candidates))
    _print_target_selector_guidance(candidates)
    while True:
        choice = input("Select target by number or IP: ").strip()
        if not choice:
            print("Target selection is required.")
            continue
        if choice.isdigit():
            index = int(choice) - 1
            if index < 0 or index >= len(candidates):
                print("Target selection out of range.")
                continue
            return candidates[index].host
        return choice


def _print_target_selector_guidance(candidates: list[Any]) -> None:
    if candidates:
        print("Enter a candidate number, or enter an IP inside the authorized scope manually.")
        return
    print(
        "No target candidates were parsed. Discovery may have timed out or returned incomplete output; "
        "enter an IP inside the authorized scope manually, or press Ctrl+C to stop."
    )


def _interactive_attack_surface_selector(candidates: list[dict[str, Any]]) -> str:
    print("")
    print("Attack Surface Focus")
    print("====================")
    print("Select one service/path for validation, RCE, or impact attempts. Schema/source lookup remains allowed.")
    print("")
    print(_format_attack_surface_table(candidates))
    while True:
        choice = _normalize_operator_choice_text(input("Select attack surface by number, id, service, or CVE: "))
        if not choice:
            print("Attack surface selection is required.")
            continue
        if _select_attack_surface_from_choice(candidates, choice) is None:
            print("Choice did not match any attack surface candidate. Use a row number, service, port, or CVE from the table.")
            continue
        return choice


def _rich_interactive_attack_surface_selector(candidates: list[dict[str, Any]]) -> str:
    return _interactive_attack_surface_selector(candidates)


def _interactive_control_strategy_selector(candidates: list[dict[str, Any]]) -> str:
    print("")
    print("Post-Primitive Direction")
    print("========================")
    print("Choose the next direction after a command primitive or feedback-capable channel is proven.")
    print("")
    print(_format_operator_option_table(candidates))
    while True:
        choice = _normalize_operator_choice_text(input("Select direction by number or id: "))
        if not choice:
            print("Post-primitive direction selection is required.")
            continue
        if _select_operator_option_from_choice(candidates, choice) is None:
            print("Choice did not match any listed direction. Select a row number or id from the table.")
            continue
        return choice


def _interactive_l4_command_selector(candidates: list[dict[str, Any]]) -> str:
    print("")
    print("L4 Command")
    print("==========")
    print("Enter the target-side command to execute through the established feedback-capable session/control channel.")
    print("")
    print(_format_operator_option_table(candidates))
    while True:
        choice = _normalize_operator_choice_text(input("Enter command, or choose a suggested proof command by number/id: "))
        if not choice:
            print("L4 command selection is required.")
            continue
        return choice


def _interactive_impact_goal_selector(candidates: list[dict[str, Any]]) -> str:
    print("")
    print("Impact Goal")
    print("===========")
    print("Choose the L5 objective to attempt through the established primitive/channel, or enter custom free text.")
    print("")
    print(_format_operator_option_table(candidates))
    while True:
        choice = _normalize_operator_choice_text(input("Select impact goal by number/id, or custom objective text: "))
        if not choice:
            print("Impact goal selection is required.")
            continue
        return choice


def _format_attack_surface_table(candidates: list[dict[str, Any]]) -> str:
    rows = []
    header = f"{'#':>2}  {'service':<18} {'cve':<16} {'status':<18} {'next':<18} title"
    rows.append(header)
    rows.append("-" * min(len(header) + 60, 140))
    for index, row in enumerate(candidates, start=1):
        service = str(row.get("service") or "-")[:18]
        cve = str(row.get("cve") or "-")[:16]
        status = str(row.get("status") or "-")[:18]
        next_goal = str(row.get("next_goal") or "-")[:18]
        title = str(row.get("title") or row.get("id") or "-").replace("\n", " ")[:70]
        rows.append(f"{index:>2}  {service:<18} {cve:<16} {status:<18} {next_goal:<18} {title}")
    return "\n".join(rows)


def _format_operator_option_table(candidates: list[dict[str, Any]]) -> str:
    rows = []
    header = f"{'#':>2}  {'id':<32} {'label':<28} summary"
    rows.append(header)
    rows.append("-" * min(len(header) + 70, 150))
    for index, row in enumerate(candidates, start=1):
        option_id = str(row.get("id") or "-")[:32]
        label = str(row.get("label") or "-")[:28]
        summary = str(row.get("summary") or row.get("guidance") or "-").replace("\n", " ")[:80]
        rows.append(f"{index:>2}  {option_id:<32} {label:<28} {summary}")
    return "\n".join(rows)


def _print_run_banner(
    args: argparse.Namespace,
    llm_config: Any,
    *,
    execute: bool,
    confirmed: bool,
    resume: bool = False,
) -> None:
    mode = "resume" if resume else "run"
    print(f"[*] NetSec Agent {mode}")
    print(
        f"    planner={getattr(args, 'planner', 'deepseek')} "
        f"provider={getattr(llm_config, 'backend', 'auto')}:{llm_config.provider} model={llm_config.model}"
    )
    print(f"    endpoint={llm_config.base_url}{llm_config.api_path}")
    print(f"    execute={execute} confirmed={confirmed}")
    target = getattr(args, "target", None) or getattr(args, "manifest", None) or getattr(args, "authorized_scope", None) or getattr(args, "run_id", "")
    if target:
        print(f"    target_input={target}")


def _live_event_printer(event_type: str, payload: dict[str, Any]) -> None:
    prefix = "[agent]"
    if event_type == "run_started":
        print(
            f"{prefix} run started id={payload.get('run_id')} mode={payload.get('mode')} "
            f"planner={payload.get('planner')} execute={payload.get('execute')}"
        )
        return
    if event_type == "target_candidates":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} discovered {len(candidates)} candidate(s)")
        for candidate in candidates[:8]:
            if not isinstance(candidate, dict):
                continue
            ports = ",".join(str(port) for port in candidate.get("open_ports", []) or []) or "none"
            print(f"{prefix} candidate {candidate.get('host')} score={candidate.get('score')} ports={ports}")
        return
    if event_type == "target_selected":
        print(f"{prefix} target selected {payload.get('target')} confirmed={payload.get('confirmed')}")
        return
    if event_type == "attack_surface_selection_required":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} attack surface selection required candidates={len(candidates)}")
        return
    if event_type == "attack_surface_selection_branch":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} attack surface branch checkpoint requested candidates={len(candidates)} phase={payload.get('phase')}")
        return
    if event_type == "attack_surface_focus_selected":
        focus = payload.get("focus") if isinstance(payload.get("focus"), dict) else {}
        print(f"{prefix} attack surface focus selected service={focus.get('service') or '-'} cve={focus.get('cve') or '-'} title={focus.get('title') or focus.get('label') or '-'}")
        return
    if event_type == "attack_surface_focus_deferred":
        print(f"{prefix} attack surface focus deferred tool={payload.get('tool_id')} service={payload.get('service') or '-'}")
        return
    if event_type == "control_strategy_selection_branch":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} post-primitive direction branch checkpoint requested candidates={len(candidates)} phase={payload.get('phase')}")
        return
    if event_type == "control_strategy_selection_required":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} post-primitive direction selection required candidates={len(candidates)}")
        return
    if event_type == "control_strategy_selected":
        strategy = payload.get("strategy") if isinstance(payload.get("strategy"), dict) else {}
        print(f"{prefix} post-primitive direction selected id={strategy.get('id') or '-'} label={strategy.get('label') or '-'}")
        return
    if event_type == "l4_command_selection_branch":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} L4 command branch checkpoint requested candidates={len(candidates)} phase={payload.get('phase')}")
        return
    if event_type == "l4_command_selection_required":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} L4 command selection required candidates={len(candidates)}")
        return
    if event_type == "l4_command_selected":
        command = payload.get("command") if isinstance(payload.get("command"), dict) else {}
        print(f"{prefix} L4 command selected command={command.get('command') or command.get('objective') or '-'}")
        return
    if event_type == "impact_goal_selection_branch":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} impact goal branch checkpoint requested candidates={len(candidates)} phase={payload.get('phase')}")
        return
    if event_type == "impact_goal_selection_required":
        candidates = payload.get("candidates") if isinstance(payload.get("candidates"), list) else []
        print(f"{prefix} impact goal selection required candidates={len(candidates)}")
        return
    if event_type == "impact_goal_selected":
        goal = payload.get("goal") if isinstance(payload.get("goal"), dict) else {}
        print(f"{prefix} impact goal selected id={goal.get('id') or '-'} label={goal.get('label') or '-'}")
        return
    if event_type == "llm_step_started":
        budget_turn = payload.get("budget_turn_count") or payload.get("llm_turn_count")
        total_turn = payload.get("total_llm_turn_count") or payload.get("llm_turn_count")
        print(
            f"{prefix} llm turn={budget_turn}/{payload.get('max_llm_turns')} total={total_turn} "
            f"event={payload.get('step_index')} phase={payload.get('phase')} "
            f"remaining={payload.get('remaining_steps')}"
        )
        return
    if event_type == "llm_step_completed":
        calls = int(payload.get("tool_call_count", 0) or 0)
        if calls:
            print(f"{prefix} llm requested {calls} tool call(s)")
        else:
            preview = str(payload.get("control_preview") or "").strip()
            print(f"{prefix} llm control {preview or 'no content'}")
        return
    if event_type == "tool_policy":
        reasons = payload.get("reasons") if isinstance(payload.get("reasons"), list) else []
        reason_text = "; ".join(str(item) for item in reasons[:2])
        print(
            f"{prefix} policy {payload.get('tool_id')} decision={payload.get('decision')} "
            f"risk={payload.get('risk_level')} {reason_text}".rstrip()
        )
        return
    if event_type == "tool_execution_started":
        mode = "execute" if payload.get("execute") else "dry-run"
        print(f"{prefix} {mode} tool={payload.get('tool_id')}")
        return
    if event_type == "tool_feedback":
        summary = strip_ansi_control(str(payload.get("summary") or "").replace("\n", " ")[:180])
        print(
            f"{prefix} feedback {payload.get('tool_id')} status={payload.get('status')} "
            f"failure={payload.get('failure_category') or 'none'} {summary}".rstrip()
        )
        return
    if event_type == "llm_control":
        reason = strip_ansi_control(str(payload.get("reason") or ""))
        print(
            f"{prefix} control action={payload.get('action')} phase={payload.get('phase')} "
            f"reason={reason}".rstrip()
        )
        return
    if event_type == "critic_completed":
        assessment = payload.get("assessment") if isinstance(payload.get("assessment"), dict) else {}
        print(
            f"{prefix} critic action={payload.get('action')} status={assessment.get('status')} "
            f"reason={assessment.get('reason') or ''}".rstrip()
        )
        return
    if event_type == "human_gate_required":
        reasons = payload.get("reasons") if isinstance(payload.get("reasons"), list) else []
        print(f"{prefix} human gate required tool={payload.get('tool_id')} reasons={'; '.join(str(item) for item in reasons)}")
        return
    if event_type == "human_gate_recorded":
        print(
            f"{prefix} human gate recorded tool={payload.get('tool_id')} risk={payload.get('risk_level')} "
            f"confirmed={payload.get('confirmed')}"
        )
        return
    if event_type == "checkpoint_written":
        budget_turn = payload.get("budget_turn_count") or payload.get("llm_turn_count")
        total_turn = payload.get("total_llm_turn_count") or payload.get("llm_turn_count")
        print(
            f"{prefix} checkpoint event={payload.get('event')} phase={payload.get('phase')} "
            f"event={payload.get('step_index')} llm_turn={budget_turn}/{payload.get('max_llm_turns')} total={total_turn}"
        )
        return
    if event_type == "run_resumed":
        fork_note = ""
        if payload.get("forked"):
            fork_note = f" forked_from={payload.get('source_run_id')}"
        print(
            f"{prefix} resumed id={payload.get('run_id')} checkpoint={payload.get('checkpoint_id')} "
            f"phase={payload.get('phase')} step={payload.get('step_index')}{fork_note}"
        )
        return
    if event_type == "run_completed":
        print(f"{prefix} run completed id={payload.get('run_id')} dir={payload.get('run_dir')}")
        return
    print(f"{prefix} {event_type}: {json.dumps(payload, ensure_ascii=False, default=str)}")


def _rich_live_event_printer(event_type: str, payload: dict[str, Any]) -> None:
    if print_live_event(event_type, payload):
        return
    _live_event_printer(event_type, payload)


def _interactive_gate_callback(payload: dict[str, Any]) -> bool:
    print("")
    print("Human Gate")
    print("==========")
    print(f"Tool: {payload.get('tool_id')}")
    print(f"Risk: {payload.get('risk_level')}")
    print(f"Mode: {payload.get('mode')}")
    print(f"Phase: {payload.get('phase')}")
    print(f"Target: {payload.get('target')}")
    reasons = payload.get("reasons") if isinstance(payload.get("reasons"), list) else []
    if reasons:
        print("Reasons:")
        for reason in reasons:
            print(f"  - {reason}")
    print("")
    print("Type CONFIRM to execute this gated action. Anything else blocks it.")
    return input("> ").strip() == "CONFIRM"


def _load_tool_arguments(args: argparse.Namespace) -> str | dict[str, Any]:
    if args.arguments and args.arguments_file:
        raise ValueError("Use either --arguments or --arguments-file, not both.")
    if args.arguments_file:
        return Path(args.arguments_file).read_text(encoding="utf-8-sig")
    if args.arguments:
        return args.arguments
    raise ValueError("Provide --arguments JSON or --arguments-file.")


def _decision_payload(decision: Any) -> dict[str, Any]:
    return {
        "decision": decision.decision.value,
        "reasons": decision.reasons,
        "tool_id": decision.tool_call.tool_id,
        "arguments": decision.modified_arguments or decision.tool_call.arguments,
    }


def _write_report(store: EvidenceStore, mode: str, tool_outputs: list[dict[str, Any]]) -> None:
    store.write_report_json(
        {
            "run_id": store.run_id,
            "mode": mode,
            "run_dir": str(store.run_dir),
            "tool_outputs": tool_outputs,
            "timeline": str(store.timeline_path),
        }
    )


def _apply_runtime_registration_to_registry(registry: ToolRegistry, output: Any) -> None:
    for finding in getattr(output, "parsed_findings", ()) or ():
        if not isinstance(finding, dict) or finding.get("type") != "tool_registration_result":
            continue
        spec = finding.get("tool_spec")
        if not isinstance(spec, dict):
            continue
        tool_id = str(spec.get("id") or "")
        if finding.get("enabled") and tool_id and not registry.has(tool_id):
            registry.register_from_mapping(spec)


def _load_run_state(path: Path) -> RunState:
    return RunState.from_dict(json.loads(path.read_text(encoding="utf-8")))


def _load_run_state_for_skills(config_path: str, run_id: str) -> RunState | None:
    try:
        output_root = load_app_config(config_path).run.output_dir
        return _load_run_state(Path(output_root) / run_id / "run-state.json")
    except Exception:
        return None


def _load_session(output_root: Path, run_id: str) -> SessionStore:
    run_dir = output_root / run_id
    if not run_dir.exists():
        raise FileNotFoundError(f"No run directory found for {run_id}")
    session = SessionStore.open_existing(run_dir, run_id)
    if not session.has_session_data():
        raise FileNotFoundError(f"No session data found for {run_id}")
    return session


def _cmd_runs_watch(output_root: Path, run_id: str, *, limit: int, interval: float, as_json: bool) -> int:
    import time

    run_dir = output_root / run_id
    if not run_dir.exists():
        raise FileNotFoundError(f"No run directory found for {run_id}")

    try:
        while True:
            session = SessionStore.open_existing(run_dir, run_id)
            if not session.has_session_data():
                raise FileNotFoundError(f"No session data found for {run_id}")
            state_path = run_dir / "run-state.json"
            state = _load_run_state(state_path) if state_path.exists() else None
            summary = session.build_replay_summary(limit=limit)
            if as_json:
                print(
                    json.dumps(
                        {
                            "run_id": run_id,
                            "has_run_state": state is not None,
                            "run_state_path": str(state_path),
                            "session_index": session.load_session_index(),
                            "summary": summary,
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                )
            else:
                print("\x1b[2J\x1b[H", end="")
                print(render_session_trace(summary))
                if state is not None:
                    print(
                        render_run_dashboard(
                            state,
                            session_index=session.load_session_index(),
                            checkpoint_count=len(session.list_checkpoints()),
                            snapshot_ok=session.verify_snapshots().get("ok"),
                            replay_summary=summary,
                        )
                    )
            time.sleep(max(0.2, float(interval)))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
