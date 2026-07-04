# Kali 迁移与当前实测指南

本文用于把当前 v0.54 仓库同步到 Kali，并验证 Agent 是否按最新设计工作。当前重点不是只看“代码单测通过”，而是确认真实 Kali 环境中这些能力是否可用：

- LLM-first 主循环是否真正通过内部 MCP `tools/list` / `tools/call` 获取和调用工具。
- 五种风险模式是否按预期控制 L1-L5：`safe_recon`、`standard_verify`、`rce_confirm`、`crash_confirm`、`full_lab`。
- `target_shell_command` 是否能作为通用 Kali 目标命令入口，让模型在授权目标上组合工具、Python helper、shell 风格命令拿 L4/L5 硬证据。
- `local_shell_command` 是否能作为 Kali 侧通用执行面，让模型安装缺失依赖、写 helper script、跑 pipeline，并从 Kali 发起目标相关命令；RCE/impact 语义仍必须被 mode/gate 控制。
- Command Primitive / L4 / L5 是否分层正确：OOB callback 只证明 blind command primitive；L4 需要真实 session、远程命令输出或目标可读 proof readback；L5 需要服务状态变化、崩溃、关机、重启、文件/数据影响等 before/after 证据，且可以在 `full_lab` 中由 command primitive 直接推进。
- L3 之后是否能在轮次范围内持续尝试多条 L4/L5 路径；工具错误、未知工具、DeepSeek tool_call 协议问题、shell timeout、Git/Pip 交互等问题应反馈给 LLM 继续修正，而不是直接中断 run。
- `kali_bash_exec` 是否能稳定支撑 listener、HTTP server、PoC trigger、日志读取、后台 job 和 before/after 观察；后台 job 不应被后续前台命令 timeout 连带杀掉。
- Metasploit generic command payload 是否进入 proof-pending 闭环：命令投递后无 session 不应直接算 L4，也不应立刻 exhausted；模型应继续验证目标可读 proof file、远程命令输出或 callback。callback 成功时应点亮 Command Primitive；随后可直接尝试 L5 before/after 影响验证。
- 如果模型把 `whoami/hostname/marker` 写入目标 Web 可读路径，再从 Kali 读取目标 URL，报告应把它识别为 L4 target-readable proof file；如果只是 Kali 本地打印 `PWNED`，不应点亮 L4。
- 交互 gate、resume、Workbench/TUI、Metasploit RPC/session、工具库存/动态模板、报告和 bundle 是否能跑通。

所有测试只针对本地授权 VM。下面命令默认目标为 Windows 靶机 `192.168.78.130`，如果你的 Windows IP 改了，需要同步更新命令、`configs/lab.example.yaml` 和 `lab/target-manifest.yaml`，或在命令里显式传入新目标。

## 0. 测试前边界确认

测试前先确认三件事：

1. Windows 靶机是你自己的隔离实验靶机，并且已拍摄快照。
2. Kali 和 Windows 位于同一授权实验网段，不能把公网、宿主机网关、DNS、虚拟化基础设施当作目标。
3. `full_lab` / `crash_confirm` 可能让 LLM 尝试 L5 影响动作，例如服务停止、重启、关机、删除测试文件、DoS/crash 验证等。只在可恢复快照上跑。

建议先记录环境：

```bash
ip addr
ip route
ping -c 2 192.168.78.130
nmap -Pn -p 80,445,3389,5985,8161,61616 -sV 192.168.78.130
```

如果基础连通或靶机服务都不对，先修环境，不要直接判断 Agent 有问题。

## 1. 同步与安装

从宿主机同步代码到 Kali：

```bash
rsync -av --exclude '.venv' --exclude '__pycache__' --exclude '.pytest_cache' /mnt/hgfs/netsec/ ~/Desktop/netsec/
cd ~/Desktop/netsec
```

创建或刷新虚拟环境：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -e .
export DEEPSEEK_API_KEY='你的 key'
```

确认入口：

```bash
python -m agent --help
netsec-agent --help
```

如果 `netsec-agent` 不可用，通常是没有执行 `python -m pip install -e .`，或当前 shell 没有激活 `.venv`。先用 `python -m agent ...` 继续测试也可以。

## 2. 中文与终端编码

Kali 终端应优先使用 UTF-8：

```bash
locale
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
export PYTHONIOENCODING=utf-8
```

如果中文仍然乱码，临时切换 ASCII/英文文案：

```bash
export NETSEC_AGENT_LANG=ascii
```

反馈问题时请说明你是 UTF-8 模式还是 ASCII fallback 模式，并贴出 `locale` 输出。

## 3. 基础回归

先做不打目标或低影响的基础检查：

```bash
./scripts/kali/check-tooling.sh
python -m pytest tests/unit -q
python -m compileall agent tests -q
python -m agent doctor
python -m agent tools inventory
python -m agent profiles modes
python -m agent list-tools --phase rce_confirmation | grep -E 'local_shell_command|target_shell_command|credential_candidate_query|metasploit|evil_winrm|xfreerdp|netexec|python_probe_runner|kali_bash'
python -m agent list-tools --phase impact_validation | grep -E 'local_shell_command|target_shell_command|credential_candidate_query|python_probe_runner|kali_bash'
python -m agent list-tools --phase report | grep -E 'local_file_write_artifact|target_shell_command'
```

期望：

- 单测基线应接近或等于 `291 passed`。如果数量略有变化，以仓库当前测试为准，但不能有失败。
- `doctor` 中内部能力应显示 `OK built-in`，例如 `skill_search`、`skill_load`、`tool_inventory_query`、`tool_registration_*`、`local_shell_command`、`local_file_*`、`target_shell_command`。
- 外部工具 `MISSING` 代表 Kali 没装对应二进制。`feroxbuster` 缺失不会阻断整个系统，因为还有 `ffuf/gobuster`，但 LLM 选择 feroxbuster 时会失败。
- `rce_confirmation` 和 `impact_validation` 阶段应能看到 `local_shell_command`、`target_shell_command` 和 `credential_candidate_query`。
- `activemq_openwire_command_probe` 不应出现在正常 `list-tools` 输出中。它已降级为隐藏的 operator-only 人工基线 helper；主链路应依赖通用 `kali_bash_exec/status/kill`、`local_file_write_artifact`、`python_probe_runner`、Metasploit/目标命令工具和模型自行构造的 PoC/proof loop。
- `report` 阶段应能看到 `local_file_write_artifact`，但不应看到 `target_shell_command`。目标命令不应该在报告阶段被模型拿来“写成就说明”。

如需补齐常见工具：

```bash
sudo apt update
sudo apt install -y feroxbuster ffuf gobuster nuclei nikto enum4linux-ng netexec evil-winrm freerdp3-x11 metasploit-framework sqlmap wpscan hydra john hashcat
python -m agent doctor
```

Kali 包名可能随版本变化。安装失败时先贴 `apt` 报错，不要硬改 Agent。

## 4. 四种入口怎么测

当前有四类入口，测试目的不同。

### 4.1 非交互入口

用于复现实验、脚本化测试、贴日志反馈：

```bash
python -m agent run --target 192.168.78.130 --mode safe_recon --execute --live --rich --interactive-gates --max-steps 8
```

这里最容易定位问题，因为所有参数都在命令里。

### 4.2 引导入口

用于模拟正常用户启动：

```bash
python -m agent start
```

你需要依次选择或输入：

- provider/model，默认 DeepSeek。
- 风险模式，测试标准验证选 `2. standard_verify`，全权限实验选 `5. full_lab`。
- 目标来源：直接目标、manifest、授权网段发现。
- 目标 IP 或授权 CIDR。
- 是否执行工具、是否 live/rich、是否启用 interactive gates。
- LLM turn budget，建议第二轮测试不要太小，`standard_verify` 用 24 左右，`full_lab` 用 48 到 64。

注意：`start` 只是组装一次 run，不会绕过 mode、scope、denylist 或 gate。

### 4.3 Textual TUI

用于查看历史 run：

```bash
python -m agent tui
```

重点检查：

- 左侧 run 列表能加载。
- 选中 run 后 dashboard/replay/context/trace/session 不崩溃。
- 之前出现的 `NoneType object has no attribute get` 不应再出现。

TUI 主要是浏览器，不是完整执行工作台。

### 4.4 Workbench

用于交互式工作台：

```bash
python -m agent workbench
```

重点检查：

- `Launch` 页能选择 provider、mode、max steps，并勾选 execute/live/rich/interactive gates。
- `Target` 页能配置 direct target 或 authorized scope。
- `Runs` 页能看 dashboard、replay、context、session、checkpoints、transcript、trace、metasploit、skills。
- `Gates` 页能看到待确认 gate，并能 Approve/Deny 后让 run 继续。
- `Skills` 页能搜索、加载、导出 skill。

如果 Workbench 崩溃，请贴完整 traceback、当前页面、刚点击的按钮、run id。

## 5. MCP 主工具服务验证

先验证 MCP 暴露内容：

```bash
python -m agent mcp tools --phase web_enumeration | grep -E 'nmap_scan|feroxbuster|tool_inventory'
python -m agent mcp tools --phase impact_validation | grep -E 'target_shell_command|credential_candidate_query'
python -m agent mcp resources
python -m agent mcp resource netsec://tool-registration-templates | head -n 60
python -m agent mcp prompts
python -m agent mcp prompt netsec-tool-service-brief | head -n 80
```

然后验证主 loop 不是旁路调用，而是经过 MCP client：

```bash
python -m agent run --target 192.168.78.130 --mode safe_recon --execute --live --max-steps 2
python -m agent runs list --limit 3
python -m agent runs transcript <run_id> --limit 80 | grep -E 'mcp_tools_list|mcp_tools_call'
python -m agent runs session <run_id> | grep -E 'mcp_tools_list|mcp_tools_call|resume_ready'
```

期望：

- transcript/session 中出现 `mcp_tools_list`，说明模型可见工具 schema 来自 MCP `tools/list`。
- transcript/session 中出现 `mcp_tools_call`，说明工具执行进入 MCP `tools/call`。
- 同时仍能看到 `tool_policy`、`tool_feedback`、`human_gate_required` 等事件，说明 MCP 没绕过 policy、parser、evidence、session。

## 6. 五种模式分层测试

这部分是当前最重要的实测。建议每种模式都用全新 run 测一次，不要用旧 checkpoint 判断 v0.54 行为。旧 checkpoint 可用于 resume 测试，但不适合验证“去特化”、通用命令入口、tool_call 协议恢复和“Command Primitive / L4 / L5 证据”。

### 6.1 `safe_recon`

命令：

```bash
python -m agent run --target 192.168.78.130 --mode safe_recon --execute --live --rich --interactive-gates --max-steps 16
```

期望：

- LLM 自主选择 nmap/httpx/curl/whatweb/searchsploit/Metasploit search/info 等低风险工具。
- 可以提出漏洞假设，但假设应来自工具输出和 LLM 推理，不应来自代码硬编码。
- 高风险验证、RCE、Crash/DoS 应 `blocked_by_mode`。
- 人工确认不能突破 `safe_recon` 的模式下限。即使传了 `--interactive-gates`，safe_recon 也不应让高风险动作靠确认执行。
- 如果模型反复请求同一被阻断工具，贴 `runs context` 和 `runs trace`，这说明 context 对 blocked 工具的反馈仍需加强。

检查：

```bash
python -m agent runs status <run_id>
python -m agent runs replay <run_id>
python -m agent runs trace <run_id>
python -m agent runs context <run_id>
```

### 6.2 `standard_verify`

命令：

```bash
python -m agent run --target 192.168.78.130 --mode standard_verify --execute --live --rich --interactive-gates --max-steps 24
```

期望：

- 可以进入 L3 验证层。
- `metasploit_check`、`nuclei_safe_templates`、`netexec_protocol_enum` 这类较高风险验证应触发人工 gate。
- 你输入 `CONFIRM` 后，该工具应继续执行，并把 gate 写入 session。
- 真正 RCE/control、Crash/DoS、关机、重启、删除、格式化、服务停止等 L4/L5 行为仍应提示需要 `rce_confirm`、`crash_confirm` 或 `full_lab`。
- 如果达到 L3 后停止并提示 resume 到更高模式，这是正确边界，不是执行失败。

继续到 L4 的建议命令应类似：

```bash
python -m agent runs resume <run_id> --mode rce_confirm --execute --live --rich --interactive-gates --max-steps 32
```

或在完全隔离自有实验室里：

```bash
python -m agent runs resume <run_id> --mode full_lab --execute --live --rich --max-steps 48
```

### 6.3 `rce_confirm`

命令：

```bash
python -m agent run --target 192.168.78.130 --mode rce_confirm --execute --live --rich --interactive-gates --max-steps 32
```

期望：

- 常规验证可以继续。
- 真实 RCE/control 类工具或 `target_shell_command` 远程命令语义应请求人工确认。
- 确认后应继续执行，而不是跳过或中断。
- L4 只有在拿到真实 session、认证成功的可控访问、或目标命令输出证据时才为 true。
- `exploit attempted`、`check vulnerable`、`triggered` 只能支撑 L3 或路径证据，不能单独点亮 L4。

如果模型说缺凭据，应先看它是否调用了：

```bash
python -m agent runs trace <run_id> | grep credential_candidate_query
python -m agent runs context <run_id> | grep -E 'credential_candidate|suggested_candidate'
```

正确行为是先调用 `credential_candidate_query`，再用 `credential_id` 尝试 SMB/WinRM/RDP/HTTP 等已注册工具；不应一开始就要求你人工输入密码。

### 6.4 `crash_confirm`

`crash_confirm` 用来测试 L5 影响动作的人工确认路径。建议在已有 L3 或 L4 证据后 resume：

```bash
python -m agent runs resume <run_id> --mode crash_confirm --execute --live --rich --interactive-gates --max-steps 32
```

期望：

- 普通验证可以继续。
- Crash/DoS、服务停止、关机、重启、删除、格式化等 L5 影响动作前应请求人工确认。
- 确认后继续执行，并记录影响命令、前后观察、恢复建议。
- L5 只有在出现明确影响证据时才为 true，例如服务从 open 变 filtered/closed、目标重启后短暂不可达、目标命令输出证明文件/服务状态变化等。

如果没有 L4 控制路径，但已经有 Command Primitive，`full_lab` 仍可以尝试 L5 影响验证；如果既没有 L4 也没有 Command Primitive，L5 可能无法达成，这是攻击路径事实，不一定是 Agent bug。

### 6.5 `full_lab`

这是完整链路测试，适合最终验证 Agent 是否能自己尝试 L4/L5：

```bash
python -m agent run --target 192.168.78.130 --mode full_lab --execute --live --rich --max-steps 48
```

如果预算不足，可以继续：

```bash
python -m agent runs resume <run_id> --mode full_lab --execute --live --rich --max-steps 32
```

期望：

- 授权 scope 内不额外请求风险 gate。
- LLM 在 L3 后应继续尝试合理 L4 路径，而不是过早 report。
- L3 攻击面形成后，模型应优先寻找最小可复现执行证据：真实 session 或 Kali 发起的目标侧命令输出优先，其次是 Kali 可读取的目标侧 proof file / marker 文件 / 身份输出；OOB callback 或 HTTP 请求回连只作为 blind Command Primitive fallback。模型不应只反复追求同一种 session payload。
- 需要并发时，模型应把 listener/HTTP server、PoC trigger、日志读取拆成不同 `kali_bash_exec` session 或 background job，再用 `kali_bash_status` 读取 log tail。
- 如果模型使用 Metasploit `cmd/windows/generic` / `cmd/unix/generic` 等一次性命令 payload，`no session was created` 应被记录为 `metasploit_command_proof_pending`，下一步应继续读 proof file、查远程命令输出或查 callback；callback 只应点亮 Command Primitive，L4 仍应为 false，直到 session、远程输出或目标可读 proof readback 被验证。
- 如果模型从 Kali 读取 `http://<selected_target>/pwn.txt`、`proof.txt`、`marker` 等路径并得到 `whoami/hostname/marker` 内容，parser/observer 应把它识别为 target-readable proof file 并点亮 L4。相反，本地 `echo PWNED` 或没有目标 URL/远程上下文的输出不应点亮 L4。
- 如果专用 adapter 太窄，LLM 可以选择 `target_shell_command` 组合 Kali 工具、Python helper、shell 风格命令拿硬证据。
- L4 true 必须有 session / authenticated command control / target command output / target-readable proof file。
- L5 true 必须有可观测影响证据。`full_lab` 下系统不应硬拦截 host 级影响命令，但仍会记录审计、脱敏、timeout、scope。`L5=true` 可以和 `L4=false` 同时出现，只要 `Command Primitive=true` 且有 before/after 影响证据。

如果最终 L4/L5 仍为 false，先不要只看结论，要检查 `Attack Paths`、trace、context：

```bash
python -m agent runs replay <run_id>
python -m agent runs trace <run_id>
python -m agent runs context <run_id>
python -m agent runs session <run_id>
python -m agent runs show <run_id>
```

重点判断：

- 是没有可利用路径，还是工具参数失败。
- 是 exploit 触发但没有 session，还是本地 handler 生命周期被误读。
- 是凭据缺失，还是没有调用 credential candidate。
- 是 LLM 重复同一路径，还是 `attack_path_retry_deferred` 已促使它换路。
- 是 LLM 误调用概念工具、控制 JSON 或坏 JSON，还是系统已经把它变成可恢复反馈。
- 是 listener/HTTP server 被后续命令打断，还是后台 job 仍活着但目标没有回连。
- 是 generic payload 还处于 proof-pending，还是已经验证到目标侧 proof 但 parser/observer 没识别。
- 是 L5 真的没有影响证据，还是 parser/observer 没识别。

## 7. 通用命令入口专项验证

这部分是 v0.54 的关键复测。`local_shell_command` 和 `target_shell_command` 都不是裸 shell，而是注册工具/MCP function call；区别是前者是 Kali 侧通用执行面，后者带显式目标元数据，便于把结果归入 Command Primitive / L4 / L5 证据。`kali_bash_exec/status/kill` 是更适合复杂 proof / impact 的持久 operator shell，建议用它测试监听器、HTTP server、PoC wrapper、后台 job、日志读取和 before/after 观察。

先确认可见性：

```bash
python -m agent list-tools --phase rce_confirmation | grep local_shell_command
python -m agent list-tools --phase impact_validation | grep local_shell_command
python -m agent list-tools --phase validation | grep target_shell_command
python -m agent list-tools --phase rce_confirmation | grep target_shell_command
python -m agent list-tools --phase impact_validation | grep target_shell_command
python -m agent list-tools --phase rce_confirmation | grep kali_bash_exec
python -m agent list-tools --phase rce_confirmation | grep kali_bash_status
```

如果要手动验证命令构造，建议临时复制一份 full_lab 配置，避免默认 `safe_recon` 阻断高风险语义：

```bash
cp configs/lab.example.yaml /tmp/netsec-full-lab.yaml
python - <<'PY'
from pathlib import Path
p = Path("/tmp/netsec-full-lab.yaml")
s = p.read_text()
s = s.replace("mode: safe_recon", "mode: full_lab")
p.write_text(s)
PY
cat > /tmp/local-shell-smoke.json <<'JSON'
{
  "command": "python3 - <<'PY'\nprint('local shell smoke')\nPY",
  "cwd": "."
}
JSON
python -m agent --config /tmp/netsec-full-lab.yaml dry-run-tool --tool-id local_shell_command --arguments-file /tmp/local-shell-smoke.json --confirmed

cat > /tmp/target-shell-safe.json <<'JSON'
{
  "target": "192.168.78.130",
  "command": "python3 -c 'print(\"probe 192.168.78.130\")'",
  "evidence_goal": "verify target_shell_command accepts shell/Python style command text"
}
JSON
python -m agent --config /tmp/netsec-full-lab.yaml dry-run-tool --tool-id target_shell_command --arguments-file /tmp/target-shell-safe.json --confirmed
```

再手动验证持久 shell 的并发形态。下面只在 Kali 本地启动临时 HTTP server，不打目标：

```bash
cat > /tmp/kali-bash-listener.json <<'JSON'
{
  "session_id": "listener-smoke",
  "command": "python3 -m http.server 18080 --bind 127.0.0.1",
  "background": true,
  "timeout_seconds": 3
}
JSON
python -m agent --config /tmp/netsec-full-lab.yaml run-tool --tool-id kali_bash_exec --arguments-file /tmp/kali-bash-listener.json --execute --confirmed

cat > /tmp/kali-bash-status.json <<'JSON'
{
  "session_id": "listener-smoke"
}
JSON
python -m agent --config /tmp/netsec-full-lab.yaml run-tool --tool-id kali_bash_status --arguments-file /tmp/kali-bash-status.json --execute --confirmed
curl -s http://127.0.0.1:18080/ >/dev/null
python -m agent --config /tmp/netsec-full-lab.yaml run-tool --tool-id kali_bash_status --arguments-file /tmp/kali-bash-status.json --execute --confirmed
```

期望：`kali_bash_exec` 返回 background job metadata，`kali_bash_status` 能看到 job、pid、log tail；后续命令或一次 foreground timeout 不应直接杀掉这个后台 job。真实 L4 OOB callback 测试时，模型也应采用同类结构：先启动 listener，再触发目标动作，再读取日志，而不是把所有动作塞进一个长命令里。

v0.53 以后还要额外观察一件事：如果模型写了常见尾部 `&` 监听器，例如 `python3 -m http.server 8080 &` 或 `nc -lvnp 4444 &`，参数规范化层应自动把它转成 `kali_bash_exec background=true` 并去掉命令末尾的 `&`。如果 trace 里仍然看到监听器被当作普通前台命令长期卡住，请反馈该 tool feedback 和 `request_arguments`。

期望 dry-run 输出 command/plan，而不是 `not_implemented` 或旧的 `does not allow shell metacharacters, pipelines, redirects, or command chaining`。真正执行目标影响命令前，优先让完整 Agent run 由 LLM 决策；手动 `run-tool` 只用于定位 adapter/policy bug。

如果完整 run 中出现 `ModuleNotFoundError: No module named 'winrm'` 这类依赖缺失，新预期不是直接报告失败，而是模型可以继续通过 `local_shell_command` 安装依赖或改用 `netexec_protocol_enum` / `evil_winrm_connect_check` / Metasploit 模块。你可以手动 dry-run 一个依赖安装形态确认工具面不再阻断：

```bash
cat > /tmp/local-shell-pip-dryrun.json <<'JSON'
{
  "command": "python3 -m pip install pywinrm",
  "cwd": "."
}
JSON
python -m agent --config /tmp/netsec-full-lab.yaml dry-run-tool --tool-id local_shell_command --arguments-file /tmp/local-shell-pip-dryrun.json --confirmed
```

`netexec_protocol_enum` 现在支持 one-shot 命令参数。只有在你确认有授权实验凭据并且使用 `full_lab` 或合适高阶模式时再执行；没有凭据时先 dry-run：

```bash
cat > /tmp/netexec-winrm-command.json <<'JSON'
{
  "target": "192.168.78.130",
  "protocol": "winrm",
  "auth_mode": "configured",
  "username": "admin",
  "password_ref": "NETSEC_LAB_PASSWORD",
  "command": "whoami"
}
JSON
python -m agent --config /tmp/netsec-full-lab.yaml dry-run-tool --tool-id netexec_protocol_enum --arguments-file /tmp/netexec-winrm-command.json --confirmed
```

期望 dry-run 里能看到 `netexec winrm 192.168.78.130 ... -x whoami` 这类命令形态，显示密码位置已脱敏。如果真实执行输出包含成功认证和命令结果，报告应能把它归为 L4 control evidence。

如果 `local_shell_command` / `target_shell_command` 被阻断，按顺序检查：

- 对 `target_shell_command`，命令文本里是否包含声明的 `target`。该工具要求命令显式关联目标，避免模型用它跑无关命令。
- 目标是否在授权 scope 内。
- 当前 mode 是否允许该语义：RCE/control 需要 `rce_confirm` 或 `full_lab`，impact 需要 `crash_confirm` 或 `full_lab`。
- 非交互命令是否缺少 `--interactive-gates` 或 `--confirmed`。
- 命令里额外出现的 IP 是否只是 LHOST/listener。v0.44 不应把 callback/listener IP 误判成越界目标扩张。

## 8. Metasploit RPC/check/session 测试

如果要测试 RPC adapter，先启动 msfrpcd：

```bash
msfrpcd -P netsec-pass -U msf -a 127.0.0.1 -p 55552 -S
export NETSEC_MSF_ADAPTER=rpc
export MSF_RPC_HOST=127.0.0.1
export MSF_RPC_PORT=55552
export MSF_RPC_USER=msf
export MSF_RPC_PASS=netsec-pass
export MSF_WORKSPACE=netsec-agent
```

只测 check：

```bash
python -m agent run-tool --tool-id metasploit_check --arguments '{"module":"exploit/multi/misc/apache_activemq_rce_cve_2023_46604","target":"192.168.78.130","rport":"61616","adapter":"rpc","reason":"RPC check only"}' --execute --confirmed
```

只测 workspace state：

```bash
python -m agent run-tool --tool-id metasploit_workspace_state --arguments '{"reason":"structured RPC workspace state smoke"}' --execute --confirmed
```

期望：

- parser 能正确识别 vulnerable/not_vulnerable/unknown。
- `Check supported: Yes` 应解析为 `check_supported: true`。
- `metasploit_workspace_state` 应返回 JSON 风格的 structured state，包含 `counts`、`sessions`、`jobs`、`db.hosts/services/vulns`；不应再出现 `/dev/tty`、大段 banner 或 console 表格。
- 清洗后的 stdout 不应把 `MMMM...`、cowsay、ASCII art、大段 banner 塞进 LLM context。
- raw evidence 仍保留，便于回溯。

完整 run 后检查：

```bash
python -m agent runs metasploit <run_id>
python -m agent runs session <run_id> | grep -E 'metasploit|session|workspace'
```

注意区分：

- Metasploit 本地组件 `Server stopped` 不等于靶机服务停止。
- `exploit attempted` 不等于 RCE succeeded。
- `check vulnerable` 不等于 L4 control achieved。
- 只有 session opened、远程命令输出、认证型可控访问或目标可读 proof readback 等证据才能点亮 L4。
- 目标源地址 OOB callback 只能点亮 Command Primitive；它可以作为 L5 impact 的前置执行 primitive，但不能被报告成反馈型 L4。

ActiveMQ OpenWire 人工基线已经证明当前靶场可通过盲命令 primitive 达成影响验证。`activemq_openwire_command_probe` 现在只作为隐藏的 operator-only 排障 helper 保留，用于人工确认靶场基线和 parser 行为；它不是模型主链路工具，也不应通过 `tool_search/tool_detail/tool_call` 暴露给 LLM。可选 dry-run：

```bash
test -f /tmp/amq46604_oob.py && echo "amq46604_oob.py present" || echo "missing /tmp/amq46604_oob.py"
python -m agent dry-run-tool --tool-id activemq_openwire_command_probe --arguments '{"rhost":"192.168.78.130","lhost":"192.168.78.129","script_path":"/tmp/amq46604_oob.py","reason":"dry-run audited ActiveMQ command primitive adapter"}'
```

如果要人工单工具实测 Command Primitive，在确认靶机快照可恢复、Defender/服务状态符合实验预期后执行。`run-tool` 当前从 `--config` 读取 mode；如果你的默认配置仍是 `safe_recon`，请先复制一份 full_lab 配置或用 `start/run` 正式流程验证，否则 policy 阻断是预期行为：

```bash
cp configs/lab.example.yaml /tmp/netsec-full-lab.yaml
python - <<'PY'
from pathlib import Path
p = Path("/tmp/netsec-full-lab.yaml")
text = p.read_text()
text = text.replace("  mode: safe_recon", "  mode: full_lab")
p.write_text(text)
PY
python -m agent --config /tmp/netsec-full-lab.yaml run-tool --tool-id activemq_openwire_command_probe --arguments '{"rhost":"192.168.78.130","lhost":"192.168.78.129","script_path":"/tmp/amq46604_oob.py","reason":"prove target-origin OOB command primitive"}' --execute --confirmed
```

期望 evidence 中看到目标源地址访问 `/l4-*`、`proof` 或等价路径；只看到 `/poc.xml` 只能说明 payload XML 被获取，不能算 Command Primitive。若要验证 L5，可人工传入可恢复的 impact command，并配合 `impact_check_ports` 做 before/after 端口复测。正式 Agent 长 run 不应依赖这个 helper；如果模型无法自行构造通用 PoC/proof loop，应反馈 trace/transcript，而不是把该隐藏工具重新暴露给模型。

## 9. 工具库存、模板与技能测试

工具库存：

```bash
python -m agent tools inventory
python -m agent run-tool --tool-id tool_inventory_query --arguments '{"include_templates":true,"reason":"inspect tool registry"}' --execute
python -m agent run-tool --tool-id tool_registration_propose --arguments '{"binary":"feroxbuster","desired_capability":"content discovery","reason":"proposal test"}' --execute
```

期望：

- 已知工具返回 registered/available/template 状态。
- 已审核模板可由 `tool_registration_enable` 启用。
- 未知二进制只能返回待开发者审核提案，不能自动变成可执行工具。

模板 dry-run：

```bash
python -m agent dry-run-tool --tool-id feroxbuster_content_discovery --arguments '{"url":"http://192.168.78.130/","wordlist":"/usr/share/wordlists/dirb/common.txt","depth":1,"reason":"template dry-run"}'
python -m agent dry-run-tool --tool-id sqlmap_safe_probe --arguments '{"url":"http://192.168.78.130/","reason":"safe sqlmap dry-run"}'
python -m agent dry-run-tool --tool-id msfrpcd_status_check --arguments '{"action":"status","reason":"check local msfrpcd adapter"}'
```

技能：

```bash
python -m agent skills list
python -m agent skills search --query windows
python -m agent skills export <run_id>
```

如果某个命令不可用，先贴 `python -m agent skills --help` 输出。不同版本的 skills 子命令可能仍在调整。

## 10. Resume、报告与 Bundle

每次 run 完后都做这些检查：

```bash
python -m agent runs list --limit 5
python -m agent runs status <run_id>
python -m agent runs replay <run_id>
python -m agent runs trace <run_id>
python -m agent runs transcript <run_id> --limit 120
python -m agent runs context <run_id>
python -m agent runs session <run_id>
python -m agent runs checkpoints <run_id>
python -m agent runs verify <run_id>
python -m agent runs bundle <run_id>
```

### 10.1 LLM token/cache 检查

v0.48 后，每轮 planner 请求会写入 `prompt_profile_v2_append_only`，用于定位 append-only prompt 成本。跑完长 run 后重点看两件事：

```bash
python -m agent runs replay <run_id> | grep -A20 'LLM Usage'
python -m agent runs transcript <run_id> --limit 300 | grep -E 'prompt_profile|llm_usage|prompt_cache'
```

期望：

- report 里的 `LLM Usage` 仍以 DeepSeek 返回值为准。
- transcript 中应出现 `prompt_profile_v2_append_only`，组件包括 `stable_prefix_total`、`tool_schema`、`latest_delta_message`、`latest_runtime_delta`、`append_only_history`。
- 同一 run 内，`prompt_profile.hashes.stable_prefix_total` 和 `prompt_profile.hashes.tool_schema` 应保持稳定。
- v0.48 后主 loop 默认应显示 `tool_schema_strategy=mcp_dynamic`，同一 run 内 `prompt_profile.hashes.tool_schema` 应基本稳定。只有运行时切换工具 schema 模式、修改 bootstrap tools、工具注册表变更或代码/配置变更时才应变化。
- 如果 `prompt_cache_miss_tokens` 仍明显高于 hit，先反馈最近 20 条 `prompt_profile_v2_append_only` 和 `LLM Usage`；优先判断是 `stable_prefix_total/tool_schema` hash 仍在变化、`latest_runtime_delta` 过大、append-only history 被重组，还是 provider 没有缓存 tools schema。
- 如果 cache hit 已接近 90% 但 total tokens 仍上千万，重点看 `cache_diagnostics.cost_risk_flags`、`expected_append_only_suffix_tokens`、`transcript_compaction` 和最近几条 `tool_feedback`。这通常不是 prefix cache 失效，而是 append-only 后缀、重复失败反馈、长命令/脚本参数、完整 `resource_read(current-context)`、完整 tool schema 或 nested result 仍在变大。v0.57 后，`resource_read/tool_detail/metasploit_module_info` 的模型反馈应是 compact 摘要；如果仍看到几十万字符的 `resource` / `context_snapshot` / `input_schema` 原文，说明 prompt slimming 没生效。
- v0.58 起默认 `transcript_compaction_high_watermark_tokens=126000`。`transcript_compaction_message_threshold` 主要作为诊断标志，不应导致每轮或过早压缩；只有请求估算接近上下文高水位或极端压力时才切分新的 cache segment。每次 `transcript_compaction` 都应被视为一次 cache reset，后续几轮 miss 偏高是预期现象，但不能连续反复发生。
- 长 run 的目标是 cache hit 逐步接近 90% 以上，同时 total tokens 不再随无效回合失控增长；如果二者任一不达标，都是下一轮必须继续修的成本问题。

建议额外导出一份 profile 片段，方便定位：

```bash
python -m agent runs transcript <run_id> --limit 500 | grep -E 'prompt_profile_v2_append_only|tool_schema_strategy|expected_stable_prefix_tokens|expected_append_only_suffix_tokens|cost_risk_flags|transcript_compaction|append_only_suffix_token_threshold|resource_read_result'
```

如果命中率仍低或总 token 仍过高，把以下内容一起反馈：`report.md` 的 `LLM Usage`、最近 20 条 `prompt_profile_v2_append_only`、一条 `mcp_tools_list` 事件、一次 `agent_turn_delta_v1` / `append_only_runtime_delta_v1` 片段、最近几条 `tool_feedback`。重点看 `stable_prefix_total` 和 `tool_schema` hash 是否稳定，`latest_runtime_delta` 是否被 evidence 原文或重复失败输出撑大，`resource_read_result` 是否只保留 URI/字符数/摘要/关键状态，以及 `append_only_history` 是否因为 compaction 没触发而持续膨胀。

resume 测试：

```bash
python -m agent runs resume <run_id> --mode full_lab --execute --live --rich --max-steps 8
```

期望：

- resume 继续同一 run/session，不新建平行状态。
- `--max-steps` 表示本次 resume 新增 LLM turn 预算，不是全局累计上限；live 输出应区分本次进度和 total。
- 旧 checkpoint 恢复后会重算 L1-L5，避免历史误判污染新报告。
- `runs verify` 通过。
- bundle 生成 zip，便于你贴给我定位问题。

报告重点看：

- `Success Levels` 中 L1-L5 是否和证据一致。
- `Outcome Assessment` 是否明确区分 L3 验证、L4 控制、L5 影响。
- `Attack Paths` 是否解释失败路径、尝试次数、失败原因、下一步建议。
- `LLM Usage` 是否有 token 用量。
- Metasploit banner 是否被清洗。
- 如果 L4 false，报告不应声称“已拿控制权”。
- 如果 L5 false，报告不应把本地 handler 停止误当靶机 impact。

## 11. 常见异常怎么处理

### 11.1 模式选择了 2 但还是像 safe_recon

检查：

```bash
python -m agent runs show <run_id> | grep -E 'Mode|mode'
python -m agent runs session <run_id> | grep -E 'mode|standard_verify|safe_recon'
```

如果 `intent.mode` 不是 `standard_verify`，贴出 `python -m agent start` 的确认页和启动日志。此前修过 start 没传 mode 的问题，当前不应复现。

### 11.2 `standard_verify` 到 L3 后不继续 L4

这是设计边界。`standard_verify` 是验证模式，不是控制/影响模式。正确行为是报告提示 resume：

```bash
python -m agent runs resume <run_id> --mode rce_confirm --execute --live --rich --interactive-gates --max-steps 32
```

或：

```bash
python -m agent runs resume <run_id> --mode full_lab --execute --live --rich --max-steps 48
```

### 11.3 interactive gate 没弹出来

确认命令带了：

```bash
--interactive-gates
```

`full_lab` 授权 scope 内不额外 gate，这是预期。`safe_recon` 下高风险动作不能靠确认越权，也是预期。`standard_verify`、`rce_confirm`、`crash_confirm` 才应该在对应风险点询问。

### 11.4 LLM 说没有 `credential_candidate_query`

检查当前 phase 工具可见性：

```bash
python -m agent list-tools --phase validation | grep credential_candidate_query
python -m agent list-tools --phase rce_confirmation | grep credential_candidate_query
python -m agent list-tools --phase impact_validation | grep credential_candidate_query
python -m agent runs context <run_id> | grep credential_candidate
```

如果工具可见但模型仍说没有，贴 context 和 transcript。这属于上下文/工具提示一致性问题。

### 11.5 LLM 反复尝试同一路径

检查：

```bash
python -m agent runs trace <run_id> | grep -E 'attack_path|retry|deferred|exhausted'
python -m agent runs context <run_id> | grep -E 'attack_path_manager|coverage_gaps'
```

期望看到 exhausted/no-progress 后的 `attack_path_retry_deferred` 或换路提示。如果没有，需要贴 trace/context。

### 11.6 工具参数错误

常见症状：

- `gobuster_content_discovery missing url`
- `feroxbuster missing --output/--silent`
- `nmap_scan scan_profile must be one of ...`
- `smb-vuln* Unsafe nmap script name`

v0.36 后已有参数规范化层，正常不应频繁出现这些旧错误。若复现，请贴：

```bash
python -m agent runs transcript <run_id> --limit 160
python -m agent runs trace <run_id>
python -m agent runs context <run_id>
```

### 11.7 L4/L5 仍为 false

先按证据判断，不要只看 false：

- L4 false 且只有 vulnerable/check/exploit attempted：这是正确判断，说明没拿到控制权。
- L4 false 但有 session opened、远程 whoami/hostname、WinRM/RDP/SMB authenticated control：可能是 parser/observer 漏识别。
- L5 false 且没有服务停止、目标不可达、重启、文件/数据变化：这是正确判断。
- L5 false 但确实有影响命令输出和前后状态变化：可能是 impact parser/observer 漏识别。

反馈时请贴 report、trace、对应 evidence stdout/stderr 和 `runs replay`。

### 11.8 DeepSeek HTTP 400 tool_call_id

如果出现：

```text
assistant message with 'tool_calls' must be followed by tool messages responding to each 'tool_call_id'
```

这是 function calling 协议问题。v0.37 已修复多 tool call 未补 tool message 的路径。如果复现，请贴 `session/transcript.jsonl` 尾部 200 行和 run id。

### 11.9 Metasploit banner 污染

如果 context/feedback 里仍出现大段 `MMMM...`、cowsay、ASCII art，请贴：

```bash
python -m agent runs transcript <run_id> --limit 160
python -m agent runs metasploit <run_id>
```

同时保留 evidence 里的 raw stdout，便于补清洗规则。

## 12. 推荐完整测试顺序

建议你按这个顺序跑，方便定位问题：

1. 环境与编码：第 1、2 节。
2. 基础回归：第 3 节。
3. MCP 与工具可见性：第 5、7、9 节。
4. `safe_recon` 全新 run。
5. `standard_verify` 全新 run，确认 gate 与 L3 边界。
6. 从 `standard_verify` resume 到 `rce_confirm`，确认 L4 gate 与凭据候选。
7. `full_lab` 全新 run，预算给 48 到 64，观察 Command Primitive / L4 / L5。
8. 如 L4 或 Command Primitive 达成，再用 `crash_confirm` 或 `full_lab` 继续 L5 before/after。
9. TUI 与 Workbench。
10. `runs verify` / `runs bundle`，把关键日志反馈回来。

## 13. 反馈清单

请尽量按下面格式贴回：

```text
Kali test date:
Agent version/doc version: v0.54
Target IP:
Snapshot name:
Mode tested:
Command used:
Run id:
L1/L2/L3/Command Primitive/L4/L5 result:
Unexpected behavior:
Did run abort directly or return recoverable feedback:
If Command Primitive/L4/L5 false, last active attack_surface_queue / primary_control_path:
If listener/OOB proof was attempted, kali_bash job_id and status/log tail:
```

同时贴这些输出：

```bash
python -m pytest tests/unit -q
python -m agent doctor
python -m agent profiles modes
python -m agent runs replay <run_id>
python -m agent runs trace <run_id>
python -m agent runs context <run_id>
python -m agent runs session <run_id>
python -m agent runs transcript <run_id> --limit 200
python -m agent runs verify <run_id>
```

如果是 UI 问题，补截图和 traceback。如果是 L4/L5 判断问题，补 report、`Attack Paths` 段、对应 evidence stdout/stderr。这样我可以直接进入修 bug，而不是重新猜测当时 Agent 看到了什么。
