from __future__ import annotations

from dataclasses import dataclass
import os
import sys
from typing import Any

from agent.core.config import AppConfig
from agent.core.policy import describe_mode
from agent.storage.session import SessionStore


@dataclass(frozen=True)
class StartOptions:
    action: str
    run_id: str | None
    checkpoint: str | None
    provider: str | None
    model: str | None
    base_url: str | None
    api_path: str | None
    auth_env: str | None
    tool_client_mode: str | None
    mcp_client_mode: str | None
    mcp_remote_url: str | None
    mcp_stdio_command: str | None
    mode: str
    target: str | None
    manifest: str | None
    authorized_scope: str | None
    selected_target: str | None
    execute: bool
    confirmed: bool
    max_steps: int | None
    interactive_target: bool
    interactive_gates: bool
    interactive_attack_surface: bool
    attack_surface_focus: str | None
    interactive_control_strategy: bool
    control_strategy: str | None
    interactive_l4_command: bool
    l4_command: str | None
    interactive_impact_goal: bool
    impact_goal: str | None
    live: bool
    rich: bool
    msf_adapter: str | None
    msf_host: str | None
    msf_port: str | None
    msf_user: str | None
    msf_pass: str | None
    msf_workspace: str | None


RISK_MODES = {
    "safe_recon": "低风险侦察与指纹识别；高风险验证会被阻断，人工确认也不能越过模式下限。",
    "standard_verify": "允许非破坏性验证和较高噪声探测；高风险验证在执行前需要人工确认。",
    "rce_confirm": "本地授权实验室内，普通测试默认可继续；真正 RCE/critical 行为前需要人工确认。",
    "crash_confirm": "本地授权实验室内，普通测试默认可继续；Crash/DoS/critical 行为前需要人工确认和快照准备。",
    "full_lab": "自有实验室全权限模式；仍强制 scope、denylist 和目标选择，但不额外做风险门控。",
}

ASCII_RISK_MODES = {
    "safe_recon": "Low-risk recon only; high-risk tools are blocked and confirmation cannot override the mode.",
    "standard_verify": "Allows non-destructive verification; high-risk verification asks for a human gate.",
    "rce_confirm": "Allows normal testing; true RCE/critical actions ask for a human gate.",
    "crash_confirm": "Allows normal testing; crash/DoS/critical actions ask for a human gate and snapshot.",
    "full_lab": "Full-permission owned-lab mode; scope, denylist, and target selection still apply.",
}


def run_start_wizard(config: AppConfig) -> StartOptions:
    lang = _lang()
    print("NetSec Agent")
    print("============")
    print(_text("按回车接受默认值；向导只负责组装一次 run，不会绕过 scope 或风险门控。",
                "Press Enter for defaults. The wizard starts one run and never bypasses scope or risk policy."))
    print("")

    action = _choose(
        _text("选择任务入口", "Select task entry"),
        [
            ("new", _text("创建新 run", "Create a new run")),
            ("resume", _text("从已有 run 的 checkpoint 恢复", "Resume from an existing checkpoint")),
        ],
        default="new",
    )

    provider = _choose(
        _text("选择模型提供方", "Select model provider"),
        [
            ("deepseek_official", _text("DeepSeek 官方 API", "DeepSeek official API")),
            ("ollama", _text("Ollama / local", "Ollama / local")),
            ("keep", _text(f"保持配置默认：{config.llm.provider}", f"Keep config default: {config.llm.provider}")),
        ],
        default="keep",
    )
    if provider == "keep":
        provider = None

    model = _prompt(_text("模型名", "Model"), default=config.llm.model)
    if model == config.llm.model:
        model = None

    base_url = _prompt("Base URL", default=config.llm.base_url)
    if base_url == config.llm.base_url:
        base_url = None

    api_path = _prompt("API path", default=config.llm.api_path)
    if api_path == config.llm.api_path:
        api_path = None

    auth_env = _prompt(_text("API key 环境变量名", "API key environment variable"), default=config.llm.auth_env)
    if auth_env == config.llm.auth_env:
        auth_env = None

    print("")
    tool_client_default = _map_legacy_tool_client_mode(config.run.tool_client_mode or config.run.mcp_client_mode) or "native"
    tool_client_mode = _choose(
        _text("选择 Tool Runtime 连接方式", "Select Tool Runtime client"),
        [
            ("native", _text("内置 native adapters，V2 默认", "Built-in native adapters, V2 default")),
            ("mcp_stdio", _text("legacy/诊断：stdio MCP bridge", "legacy/diagnostic: stdio MCP bridge")),
            ("mcp_http", _text("legacy/诊断：HTTP MCP bridge", "legacy/diagnostic: HTTP MCP bridge")),
        ],
        default=tool_client_default,
    )
    mcp_remote_url = None
    mcp_stdio_command = None
    if tool_client_mode == "mcp_http":
        mcp_remote_url = _prompt("MCP bridge HTTP URL", default=config.run.mcp_remote_url or "http://127.0.0.1:8765")
    elif tool_client_mode == "mcp_stdio":
        mcp_stdio_command = _prompt(
            _text("stdio MCP bridge 命令，留空使用默认诊断 bridge", "stdio MCP bridge command, blank for diagnostic default"),
            default=" ".join(config.run.mcp_stdio_command),
        ) or None

    print("")
    print(_text("安全模式：", "Risk modes:"))
    descriptions = ASCII_RISK_MODES if lang == "ascii" else RISK_MODES
    for index, (mode_name, description) in enumerate(descriptions.items(), start=1):
        marker = _text(" (默认)", " (default)") if mode_name == config.run.mode else ""
        print(f"  {index}. {mode_name}{marker} - {description}")
    mode = _choose(
        _text("选择安全模式", "Select risk mode"),
        [(mode_name, description) for mode_name, description in descriptions.items()],
        default=config.run.mode,
    )

    target = manifest = authorized_scope = selected_target = None
    interactive_target = False
    run_id = checkpoint = None

    if action == "resume":
        recent_runs = _list_recent_runs(config)
        if recent_runs:
            print("")
            print(_text("最近运行：", "Recent runs:"))
            for index, item in enumerate(recent_runs, start=1):
                checkpoint_count = len(item["checkpoints"])
                print(
                    f"  {index}. {item['run_id']} | phase={item['phase'] or '-'} | "
                    f"target={item['target'] or '-'} | checkpoints={checkpoint_count} | resume={item['resume_ready']}"
                )
            run_choice = _choose(
                _text("选择要恢复的 run", "Select run to resume"),
                [(item["run_id"], f"phase={item['phase'] or '-'} target={item['target'] or '-'}") for item in recent_runs],
                default=recent_runs[0]["run_id"],
            )
            run_id = run_choice
            chosen = next((item for item in recent_runs if item["run_id"] == run_choice), None)
            if chosen and chosen["checkpoints"]:
                print("")
                print(_text("可用 checkpoint：", "Available checkpoints:"))
                for index, item in enumerate(chosen["checkpoints"], start=1):
                    print(
                        f"  {index}. {item['checkpoint_id']} | phase={item['phase'] or '-'} | "
                        f"step={item['step_index']} | at={item['created_at'] or '-'}"
                    )
                checkpoint = _choose(
                    _text("选择 checkpoint", "Select checkpoint"),
                    [
                        (item["checkpoint_id"], f"phase={item['phase'] or '-'} step={item['step_index']}")
                        for item in chosen["checkpoints"]
                    ],
                    default=chosen["checkpoints"][-1]["checkpoint_id"],
                )
            else:
                checkpoint = _prompt(_text("Checkpoint id/path，留空则使用 latest", "Checkpoint id/path, blank for latest"), default="") or None
        else:
            run_id = _prompt("Run ID", default="")
            if not run_id:
                raise ValueError(_text("恢复任务必须提供 run id。", "A resume task requires a run id."))
            checkpoint = _prompt(_text("Checkpoint id/path，留空则使用 latest", "Checkpoint id/path, blank for latest"), default="") or None
    else:
        print("")
        target_mode = _choose(
            _text("选择目标模式", "Select target mode"),
            [
                ("target", _text("直接输入目标 IP/host", "Direct target IP/host")),
                ("manifest", _text("读取 manifest", "Read manifest")),
                ("authorized_scope", _text("扫描授权网段并选择目标", "Scan authorized scope and choose target")),
            ],
            default="target",
        )
        if target_mode == "target":
            target = _prompt(_text("目标 IP/host", "Target IP/host"), default=_first_allowed_host(config))
        elif target_mode == "manifest":
            manifest = _prompt(_text("Manifest 路径", "Manifest path"), default=str(config.lab.manifest or ""))
        else:
            authorized_scope = _prompt(_text("授权 CIDR", "Authorized CIDR"), default=_first_allowed_host(config))
            selected_target = _prompt(
                _text("预选目标 IP/host，留空则运行时再选", "Preselected target IP/host, blank to choose during run"),
                default="",
            ) or None
            interactive_target = True

    print("")
    print(_text("范围确认：", "Scope confirmation:"))
    print(f"  allowed_hosts={list(config.scope.allowed_hosts)}")
    if authorized_scope:
        print(f"  authorized_scope={authorized_scope}")
    if target:
        print(f"  selected_target={target}")
    if selected_target:
        print(f"  preselected_target={selected_target}")
    print(f"  effective_allowed_hosts={_effective_allowed_hosts(config, target=target, authorized_scope=authorized_scope)}")
    print(f"  denied_hosts={list(config.scope.denied_hosts)}")
    print(f"  mode={mode}")
    print(f"  mode_policy={describe_mode(mode)}")
    if not _confirm(_text("确认以上范围与风险模式？", "Confirm the scope and risk mode above?"), default=True):
        raise KeyboardInterrupt(_text("用户取消 start wizard。", "User cancelled start wizard."))

    execute = _confirm(_text("是否实际执行已批准工具？选否则为 dry-run", "Execute approved tools? No means dry-run"), default=False)

    confirmed = False
    interactive_gates = False
    if mode == "safe_recon":
        print(_text(
            "提示：safe_recon 不接受高风险确认；高风险工具会被阻断。需要验证时请改用 standard_verify。",
            "Note: safe_recon does not accept high-risk confirmation; high-risk tools are blocked. Use standard_verify for validation.",
        ))
    elif mode == "full_lab":
        confirmed = True
        print(_text(
            "提示：full_lab 在授权 scope 内不做额外风险门控，但仍会阻断 denylist 和越界目标。",
            "Note: full_lab skips risk gates inside authorized scope, while denylist/out-of-scope targets remain blocked.",
        ))
    else:
        interactive_gates = _confirm(
            _text("遇到当前模式可确认的 gate 时，是否在运行中询问？", "Ask interactively when the current mode can confirm a gate?"),
            default=True,
        )
        confirmed = False

    interactive_attack_surface = mode in {"rce_confirm", "crash_confirm", "full_lab"}
    attack_surface_focus = None
    interactive_control_strategy = mode in {"rce_confirm", "crash_confirm", "full_lab"}
    control_strategy = None
    interactive_l4_command = mode in {"rce_confirm", "full_lab"}
    l4_command = None
    interactive_impact_goal = mode in {"crash_confirm", "full_lab"}
    impact_goal = None
    if interactive_attack_surface or interactive_control_strategy or interactive_l4_command or interactive_impact_goal:
        print(
            _text(
                "提示：高阶模式会在运行到对应证据分支时再询问攻击面、控制策略和影响目标；start 不预设这些未来选择。",
                "Note: high modes ask attack-surface, control-strategy, and impact-goal questions only at the matching runtime branch; start does not preselect future choices.",
            )
        )

    print("")
    print(_text(
        "Metasploit RPC：如需启用，下面可直接写入本次运行的环境覆盖；留空则保持默认。",
        "Metasploit RPC: optionally override runtime environment for this run; leave blank for defaults.",
    ))
    msf_adapter = _prompt("NETSEC_MSF_ADAPTER", default="") or None
    msf_host = _prompt("MSF_RPC_HOST", default="") or None
    msf_port = _prompt("MSF_RPC_PORT", default="") or None
    msf_user = _prompt("MSF_RPC_USER", default="") or None
    msf_pass = _prompt("MSF_RPC_PASS", default="") or None
    msf_workspace = _prompt("MSF_WORKSPACE", default="") or None

    max_steps_text = _prompt(_text("LLM turn budget，留空使用配置默认", "LLM turn budget, blank for config default"), default="")
    max_steps = int(max_steps_text) if max_steps_text.strip() else None
    live = _confirm(_text("实时显示 Agent loop？", "Show live Agent loop?"), default=True)
    rich = _confirm(_text("使用 Rich 彩色输出？", "Use Rich color output?"), default=True)

    return StartOptions(
        action=action,
        run_id=run_id,
        checkpoint=checkpoint,
        provider=provider,
        model=model,
        base_url=base_url,
        api_path=api_path,
        auth_env=auth_env,
        tool_client_mode=tool_client_mode,
        mcp_client_mode=tool_client_mode,
        mcp_remote_url=mcp_remote_url,
        mcp_stdio_command=mcp_stdio_command,
        mode=mode,
        target=target,
        manifest=manifest,
        authorized_scope=authorized_scope,
        selected_target=selected_target,
        execute=execute,
        confirmed=confirmed,
        max_steps=max_steps,
        interactive_target=interactive_target,
        interactive_gates=interactive_gates,
        interactive_attack_surface=interactive_attack_surface,
        attack_surface_focus=attack_surface_focus,
        interactive_control_strategy=interactive_control_strategy,
        control_strategy=control_strategy,
        interactive_l4_command=interactive_l4_command,
        l4_command=l4_command,
        interactive_impact_goal=interactive_impact_goal,
        impact_goal=impact_goal,
        live=live,
        rich=rich,
        msf_adapter=msf_adapter,
        msf_host=msf_host,
        msf_port=msf_port,
        msf_user=msf_user,
        msf_pass=msf_pass,
        msf_workspace=msf_workspace,
    )


def _choose(prompt: str, choices: list[tuple[str, str]], *, default: str) -> str:
    values = [value for value, _ in choices]
    default_index = values.index(default) + 1 if default in values else 1
    while True:
        print(prompt)
        for index, (value, description) in enumerate(choices, start=1):
            marker = _text(" (默认)", " (default)") if index == default_index else ""
            print(f"  {index}. {value}{marker} - {description}")
        raw = input(f"> [{default_index}] ").strip()
        if not raw:
            return values[default_index - 1]
        if raw.isdigit() and 1 <= int(raw) <= len(values):
            return values[int(raw) - 1]
        if raw in values:
            return raw
        print(_text("请输入编号或有效选项。", "Enter a number or valid option."))


def _prompt(prompt: str, *, default: str) -> str:
    suffix = f" [{default}]" if default else ""
    raw = input(f"{prompt}{suffix}: ").strip()
    return raw or default


def _confirm(prompt: str, *, default: bool) -> bool:
    marker = "Y/n" if default else "y/N"
    raw = input(f"{prompt} [{marker}]: ").strip().lower()
    if not raw:
        return default
    return raw in {"y", "yes", "1", "true", "是", "确认", "同意"}


def _first_allowed_host(config: AppConfig) -> str:
    return config.scope.allowed_hosts[0] if config.scope.allowed_hosts else ""


def _effective_allowed_hosts(config: AppConfig, *, target: str | None, authorized_scope: str | None) -> list[str]:
    allowed = list(config.scope.allowed_hosts)
    if target and target not in allowed:
        allowed.append(target)
    if authorized_scope and authorized_scope not in allowed:
        allowed.append(authorized_scope)
    return allowed


def _list_recent_runs(config: AppConfig) -> list[dict[str, Any]]:
    root = config.run.output_dir
    if not root.exists():
        return []
    runs: list[dict[str, Any]] = []
    for run_dir in sorted((path for path in root.iterdir() if path.is_dir()), reverse=True)[:8]:
        try:
            session = SessionStore.open_existing(run_dir, run_dir.name)
            index = session.load_session_index()
            runs.append(
                {
                    "run_id": run_dir.name,
                    "phase": index.get("latest_phase", ""),
                    "target": index.get("selected_target", ""),
                    "resume_ready": bool(index.get("resume_ready", False)),
                    "checkpoints": _resume_checkpoint_summaries(session),
                }
            )
        except Exception:
            continue
    return runs


BRANCH_CHECKPOINT_EVENTS = {
    "attack_surface_selection_branch",
    "control_strategy_selection_branch",
    "l4_command_selection_branch",
    "impact_goal_selection_branch",
}


def _resume_checkpoint_summaries(
    session: SessionStore,
    *,
    recent_limit: int = 5,
    branch_limit: int = 10,
) -> list[dict[str, Any]]:
    """Return resume-friendly checkpoints.

    The start wizard should not hide durable operator branch points behind the
    last few ordinary tool/critic checkpoints.  Keep those branch checkpoints
    visible, while still including the latest checkpoint as the default resume
    target.
    """

    all_checkpoints = session.list_checkpoint_summaries()
    if not all_checkpoints:
        return []
    branch_checkpoints = [
        item for item in all_checkpoints if str(item.get("event") or "") in BRANCH_CHECKPOINT_EVENTS
    ][-branch_limit:]
    selected_ids = {
        str(item.get("checkpoint_id") or "")
        for item in [*branch_checkpoints, *all_checkpoints[-recent_limit:], all_checkpoints[-1]]
        if str(item.get("checkpoint_id") or "")
    }
    return [
        item for item in all_checkpoints if str(item.get("checkpoint_id") or "") in selected_ids
    ]


def _map_legacy_tool_client_mode(value: str | None) -> str | None:
    if not value:
        return None
    return {
        "in_process": "native",
        "stdio": "mcp_stdio",
        "remote_http": "mcp_http",
    }.get(value, value)


def options_to_run_kwargs(options: StartOptions) -> dict[str, Any]:
    return {
        "provider": options.provider,
        "model": options.model,
        "base_url": options.base_url,
        "api_path": options.api_path,
        "auth_env": options.auth_env,
        "tool_client_mode": options.tool_client_mode,
        "mcp_client_mode": options.mcp_client_mode,
        "mcp_remote_url": options.mcp_remote_url,
        "mcp_stdio_command": options.mcp_stdio_command,
        "mode": options.mode,
        "run_id": options.run_id,
        "checkpoint": options.checkpoint,
        "target": options.target,
        "manifest": options.manifest,
        "authorized_scope": options.authorized_scope,
        "selected_target": options.selected_target,
        "execute": options.execute,
        "confirmed": options.confirmed,
        "max_steps": options.max_steps,
        "interactive_target": options.interactive_target,
        "interactive_gates": options.interactive_gates,
        "interactive_attack_surface": options.interactive_attack_surface,
        "attack_surface_focus": options.attack_surface_focus,
        "interactive_control_strategy": options.interactive_control_strategy,
        "control_strategy": options.control_strategy,
        "interactive_l4_command": options.interactive_l4_command,
        "l4_command": options.l4_command,
        "interactive_impact_goal": options.interactive_impact_goal,
        "impact_goal": options.impact_goal,
        "live": options.live,
        "rich": options.rich,
        "planner": "deepseek",
        "ask_model": False,
        "msf_adapter": options.msf_adapter,
        "msf_host": options.msf_host,
        "msf_port": options.msf_port,
        "msf_user": options.msf_user,
        "msf_pass": options.msf_pass,
        "msf_workspace": options.msf_workspace,
    }


def _text(zh: str, ascii_text: str) -> str:
    return ascii_text if _lang() == "ascii" else zh


def _lang() -> str:
    requested = os.environ.get("NETSEC_AGENT_LANG", "").strip().lower()
    if requested in {"ascii", "en", "english"}:
        return "ascii"
    if requested in {"zh", "cn", "chinese"}:
        return "zh"
    encoding = (getattr(sys.stdout, "encoding", None) or "").lower()
    if "utf" not in encoding:
        return "ascii"
    return "zh"
